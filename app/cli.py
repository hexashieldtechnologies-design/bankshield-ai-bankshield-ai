"""bankshield-ai CLI (v0.7): bankshield serve|demo|scenarios|config-check|version"""
from __future__ import annotations
import argparse, json, sys
from . import __version__
from .config import validate_config

def main(argv=None):
    p=argparse.ArgumentParser(prog="bankshield",description="bankshield-ai defensive prototype (synthetic data only)")
    sub=p.add_subparsers(dest="command")
    s=sub.add_parser("serve"); s.add_argument("--host",default="127.0.0.1"); s.add_argument("--port",type=int,default=8000)
    sub.add_parser("demo"); sub.add_parser("scenarios"); sub.add_parser("config-check"); sub.add_parser("version")
    args=p.parse_args(argv)
    cmd=args.command or "version"
    if cmd=="version": print(f"bankshield-ai {__version__}"); return 0
    if cmd=="config-check":
        result=validate_config(); print(json.dumps(result,indent=2)); return 0 if result["valid"] else 2
    if cmd=="demo":
        from .generator import run_demo; print(json.dumps(run_demo(),indent=2,default=str)); return 0
    if cmd=="scenarios":
        from .generator import run_all_scenarios; print(json.dumps(run_all_scenarios(),indent=2,default=str)); return 0
    if cmd=="serve":
        result=validate_config()
        if not result["valid"]:
            print(json.dumps(result,indent=2),file=sys.stderr); return 2
        import uvicorn; uvicorn.run("app.main:app",host=args.host,port=args.port); return 0
    return 2
if __name__=="__main__": raise SystemExit(main())
