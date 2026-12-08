"""Generate optional Vercel SPA/reverse-proxy configuration from a real backend origin."""
import json,sys
from pathlib import Path
from urllib.parse import urlsplit
if len(sys.argv)!=2:
    raise SystemExit("Usage: python scripts/configure_vercel.py <actual HTTPS backend origin>")
origin=sys.argv[1].rstrip("/")
p=urlsplit(origin)
if p.scheme!="https" or not p.hostname or p.username or p.password or p.query or p.fragment or p.path or any(c.isspace() for c in origin):
    raise SystemExit("Supply a real HTTPS origin without path, credentials, query or fragment.")
security={
    "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Strict-Transport-Security":"max-age=31536000"
}
config={"framework":"vite","buildCommand":"npm run build","outputDirectory":"dist",
        "rewrites":[{"source":"/api/:path*","destination":origin+"/api/:path*"},{"source":"/scanner","destination":"/index.html"},{"source":"/dashboard","destination":"/index.html"},{"source":"/methodology","destination":"/index.html"}],
        "headers":[{"source":"/(.*)","headers":[{"key":k,"value":v} for k,v in security.items()]},{"source":"/api/(.*)","headers":[{"key":"Cache-Control","value":"no-store"}]}]}
path=Path(__file__).resolve().parents[1]/"frontend/vercel.json"
path.write_text(json.dumps(config,indent=2)+"\n")
print("Generated frontend/vercel.json. Verify the real backend and proxy after deployment.")
