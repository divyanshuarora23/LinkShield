import os, re, hashlib, time, uuid, threading, logging, asyncio
from contextlib import suppress
from contextlib import asynccontextmanager
from datetime import datetime,timezone
from pathlib import Path
from typing import Annotated, Literal, Any
from fastapi import FastAPI, Request, HTTPException, Query
from fastapi.responses import JSONResponse, FileResponse
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ConfigDict, StrictBool
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from .engine import analyze,parse,InvalidURL
from .intelligence import lookup
from . import db

class ScanRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    url: Annotated[str,Field(min_length=1,max_length=4096,strict=True)]
    save_history: StrictBool=False
    use_external_intelligence: StrictBool=False

class Finding(BaseModel):
    id: str
    category: str
    title: str
    severity: str
    points: int
    evidence: str
    description: str
    action: str
    source: str = "local heuristic"

class Report(BaseModel):
    scan_id: str
    risk_score: int = Field(ge=0,le=100)
    risk_level: Literal["LOW","MODERATE","HIGH","CRITICAL"]
    hostname: str
    findings: list[Finding]
    feature_summary: dict[str,Any]
    breakdown: dict[str,int]
    category_limits: dict[str,int]
    confirmed_match_adjustment: int
    intelligence_status: Literal["NOT_CHECKED","PROVIDER_UNAVAILABLE","NO_KNOWN_THREAT","THREAT_FOUND"]
    intelligence: list[dict[str,str]]
    recommendations: list[str]
    scanned_at: str
    saved: bool
    disclaimer: str

class RateLimiter:
    def __init__(self,local=30,global_limit=300):
        self.local,self.global_limit=local,global_limit
        self.lock=threading.Lock()
        self.window=-1
        self.counts={}
        self.total=0
    def allow(self,key):
        with self.lock:
            window=int(time.monotonic()//60)
            if window!=self.window:
                self.window=window
                self.counts={}
                self.total=0
            count=self.counts.get(key,0)
            if count>=self.local or self.total>=self.global_limit: return False
            self.counts[key]=count+1
            self.total+=1
            return True

def err(status,message):
    return JSONResponse({"error":message},status_code=status)

class Guard:
    """ASGI guard, bounded streamed request bodies, no trust in client forwarding headers."""
    def __init__(self,app,limiter,production=False):
        self.app,self.limiter,self.production=app,limiter,production
    async def __call__(self,scope,receive,send):
        if scope["type"]!="http":
            return await self.app(scope,receive,send)
        path=scope["path"]
        async def secured(message):
            if message["type"]=="http.response.start":
                headers=message.setdefault("headers",[])
                headers.extend([(b"x-content-type-options",b"nosniff"),(b"x-frame-options",b"DENY"),(b"referrer-policy",b"no-referrer"),(b"permissions-policy",b"camera=(), microphone=(), geolocation=()"),(b"cross-origin-opener-policy",b"same-origin")])
                if path not in ("/docs","/redoc","/docs/oauth2-redirect"):
                    headers.append((b"content-security-policy",b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"))
                if path.startswith("/api") or path=="/openapi.json":
                    headers.append((b"cache-control",b"no-store"))
                if self.production: headers.append((b"strict-transport-security",b"max-age=31536000"))
            await send(message)
        if path.startswith("/api/") and scope["method"]!="OPTIONS":
            # socket peer only; production edge must set trusted proxy policy explicitly.
            peer=(scope.get("client") or ("unknown",0))[0]
            if not self.limiter.allow(peer):
                response=err(429,"Too many requests. Please try again in a minute.")
                response.headers["Retry-After"]="60"
                return await response(scope,receive,secured)
        if scope["method"] in ("POST","PUT","PATCH"):
            chunks=[]; size=0
            while True:
                message=await receive()
                if message["type"]=="http.disconnect": return
                chunk=message.get("body",b""); size+=len(chunk)
                if size>16384: return await err(413,"Request body is too large.")(scope,receive,secured)
                chunks.append(chunk)
                if not message.get("more_body"): break
            body=b"".join(chunks)
            delivered=False
            original=receive
            async def replay():
                nonlocal delivered
                if delivered: return await original()
                delivered=True
                return {"type":"http.request","body":body,"more_body":False}
            receive=replay
        started=False
        async def tracked(message):
            nonlocal started
            if message["type"]=="http.response.start": started=True
            await secured(message)
        try:
            await self.app(scope,receive,tracked)
        except Exception as exc:
            logging.getLogger("linkshield").error("Request failed (%s)",type(exc).__name__)
            if not started: await err(500,"Analysis could not be completed. Please try again.")(scope,receive,secured)
            else: raise

def make_app():
    prod=os.getenv("APP_ENV","development")=="production"
    origins=[x.strip() for x in os.getenv("CORS_ORIGINS","http://localhost:5173,http://127.0.0.1:5173" if not prod else "").split(",") if x.strip()]
    for origin in origins:
        from urllib.parse import urlsplit
        p=urlsplit(origin)
        if p.scheme not in (("https",) if prod else ("http","https")) or not p.hostname or p.path or p.query or p.fragment or p.username or "*" in origin:
            raise RuntimeError("Invalid CORS origin configuration")
    @asynccontextmanager
    async def lifespan(app):
        app.state.engine=db.create_db()
        def cleanup():
            with app.state.engine.begin() as c: db.prune(c)
        await asyncio.to_thread(cleanup)
        async def purge_loop():
            while True:
                await asyncio.sleep(3600)
                try: await asyncio.to_thread(cleanup)
                except SQLAlchemyError:
                    logging.getLogger("linkshield").warning("Scheduled history cleanup failed")
        task=asyncio.create_task(purge_loop())
        try: yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError): await task
            app.state.engine.dispose()
    app=FastAPI(title="LinkShield API",version="1.0.0",redirect_slashes=False,lifespan=lifespan,docs_url=None if prod else "/docs",redoc_url=None)
    app.add_middleware(Guard,limiter=RateLimiter(int(os.getenv("RATE_LIMIT_PER_MIN","30")),int(os.getenv("GLOBAL_RATE_LIMIT_PER_MIN","300"))),production=prod)
    app.add_middleware(CORSMiddleware,allow_origins=origins,allow_methods=["GET","POST","DELETE"],allow_headers=["Content-Type","X-History-Key"],allow_credentials=False)
    @app.exception_handler(RequestValidationError)
    async def bad_input(request,exc): return err(422,"Invalid request. Check the URL and input fields.")
    @app.exception_handler(HTTPException)
    async def http_error(request,exc): return err(exc.status_code,str(exc.detail))
    @app.exception_handler(SQLAlchemyError)
    async def db_error(request,exc): return err(503,"History storage is temporarily unavailable.")
    @app.exception_handler(Exception)
    async def unknown_error(request,exc):
        logging.getLogger("linkshield").error("Unhandled request error (%s)",type(exc).__name__)
        return err(500,"Analysis could not be completed. Please try again.")
    def owner(request):
        key=request.headers.get("X-History-Key","")
        if not re.fullmatch(r"[a-f0-9]{64}",key):
            raise HTTPException(401,"A valid private history key is required.")
        return hashlib.sha256(key.encode()).hexdigest()
    @app.get("/api/v1/health")
    def health(request:Request):
        with request.app.state.engine.connect() as c: c.execute(text("SELECT 1"))
        return {"status":"ok","database":"ok"}
    @app.post("/api/v1/scan",response_model=Report)
    def scan(payload:ScanRequest,request:Request):
        try: parse(payload.url)
        except InvalidURL as exc: raise HTTPException(422,str(exc)) from None
        key=owner(request) if payload.save_history else None
        report=analyze(payload.url,lookup(payload.url,payload.use_external_intelligence))
        report.update(scan_id=str(uuid.uuid4()),scanned_at=datetime.now(timezone.utc).isoformat(),saved=payload.save_history)
        if key: db.save(request.app.state.engine,key,report)
        return report
    @app.get("/api/v1/history")
    def history(request:Request,limit:int=Query(50,ge=1,le=100),offset:int=Query(0,ge=0,le=10000)):
        return {"items":db.records(request.app.state.engine,owner(request),limit,offset)}
    @app.get("/api/v1/history/{scan_id}",response_model=Report)
    def one(scan_id:uuid.UUID,request:Request):
        record=db.get(request.app.state.engine,owner(request),str(scan_id))
        if not record: raise HTTPException(404,"Scan not found.")
        return record
    @app.delete("/api/v1/history/{scan_id}")
    def remove(scan_id:uuid.UUID,request:Request):
        if not db.delete(request.app.state.engine,owner(request),str(scan_id)): raise HTTPException(404,"Scan not found.")
        return {"deleted":True}
    @app.get("/api/v1/stats")
    def stats(request:Request):
        from collections import Counter
        rows=db.records(request.app.state.engine,owner(request))
        counts=Counter(x["risk_level"] for x in rows)
        common=Counter(f["title"] for x in rows for f in x["findings"])
        return {"total":len(rows),"distribution":{x:counts[x] for x in ["LOW","MODERATE","HIGH","CRITICAL"]},"common":[{"title":k,"count":v} for k,v in common.most_common(5)]}
    dist=Path(os.getenv("STATIC_DIR",str(Path(__file__).resolve().parents[2]/"frontend/dist")))
    if (dist/"index.html").is_file():
        if (dist/"assets").is_dir(): app.mount("/assets",StaticFiles(directory=dist/"assets"),name="assets")
        @app.get("/",include_in_schema=False)
        @app.get("/scanner",include_in_schema=False)
        @app.get("/dashboard",include_in_schema=False)
        @app.get("/methodology",include_in_schema=False)
        def frontend(): return FileResponse(dist/"index.html",headers={"Cache-Control":"no-cache"})
    return app
app=make_app()
