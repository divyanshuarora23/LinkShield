"""Evaluate local detection only on a user-supplied held-out CSV of url,label (0/1)."""
import csv,sys,time,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"backend"))
from app.engine import analyze,InvalidURL
def main(path):
    rows=list(csv.DictReader(open(path,encoding="utf-8")))
    counts={name:{"tp":0,"tn":0,"fp":0,"fn":0,"time":0.0} for name in ["simple_rules","lexical_only","multi_signal"]}
    seen=set(); skipped=0
    for row in rows:
        url=row["url"]; label=row["label"]
        if label not in ("0","1"): raise ValueError("Labels must be 0 or 1")
        if url in seen: skipped+=1; continue
        seen.add(url)
        start=time.perf_counter()
        try: report=analyze(url)
        except InvalidURL: skipped+=1; continue
        elapsed=time.perf_counter()-start
        ids={x["id"] for x in report["findings"]}
        predictions={"simple_rules":bool(ids & {"D01","S01","P03"}),"lexical_only":sum(report["breakdown"][k] for k in ("domain","structure","patterns"))>=25,"multi_signal":report["risk_score"]>=25}
        for name,pred in predictions.items():
            result=counts[name]; result["time"]+=elapsed
            result["tp" if pred and label=="1" else "fp" if pred else "fn" if label=="1" else "tn"]+=1
    def div(a,b): return a/b if b else None
    for name,r in counts.items():
        tp,tn,fp,fn=[r[k] for k in ("tp","tn","fp","fn")]
        n=tp+tn+fp+fn
        r.update(precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn),accuracy=div(tp+tn,n),false_positive_rate=div(fp,fp+tn),shared_extraction_latency_ms=div(r.pop("time")*1000,n))
    print(json.dumps({"rows":len(rows),"duplicates_or_invalid_skipped":skipped,"results":counts,"note":"Latency measures shared full extraction, not individual baseline runtime. No external reputation."},indent=2))
if __name__=="__main__": main(sys.argv[1])
