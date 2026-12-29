"""Run the 1,113-transaction synthetic attack simulation from the CLI.

Usage: python demo.py
"""
import json

from app.generator import run_demo

if __name__ == "__main__":
    result = run_demo()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print(
        f"\nResult: {result['attempted_transactions']} attempted · "
        f"detection at transaction #{result['detection_at_transaction']} · "
        f"Rs.{result['protected_amount_inr']:,} protected "
        f"({result['protected_percent']}%) · synthetic data only"
    )
