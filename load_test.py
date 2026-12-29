"""Synthetic load test: python load_test.py --requests 500 --concurrency 10
Uses in-process TestClient; no real bank system is touched."""
from __future__ import annotations
import argparse, statistics, time
from concurrent.futures import ThreadPoolExecutor

def one(i):
    from fastapi.testclient import TestClient
    from app.main import app
    start=time.perf_counter()
    with TestClient(app) as client:
        r=client.post("/api/v1/transactions/score",json={
            "transaction_id":f"LOAD-{i}","from_account":"ACC-LOAD","to_account":"ACC-PAYEE",
            "amount":1000+(i%50),"channel":"upi","beneficiary_added_minutes_ago":10000})
    return r.status_code,(time.perf_counter()-start)*1000

def main():
    p=argparse.ArgumentParser(); p.add_argument("--requests",type=int,default=200)
    p.add_argument("--concurrency",type=int,default=10); a=p.parse_args()
    start=time.perf_counter()
    with ThreadPoolExecutor(max_workers=a.concurrency) as pool:
        results=list(pool.map(one,range(a.requests)))
    elapsed=time.perf_counter()-start; lat=sorted(x[1] for x in results)
    ok=sum(1 for x in results if x[0]==200)
    print(f"requests={a.requests} ok={ok} elapsed={elapsed:.2f}s rps={a.requests/elapsed:.1f} "
          f"avg_ms={statistics.mean(lat):.2f} p95_ms={lat[int(len(lat)*.95)-1]:.2f}")
    return 0 if ok==a.requests else 1
if __name__=="__main__": raise SystemExit(main())
