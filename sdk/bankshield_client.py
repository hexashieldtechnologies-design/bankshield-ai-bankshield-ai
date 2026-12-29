"""bankshield-ai Python SDK client (Phase 3 v0.5, stdlib only).

Example:
    from sdk.bankshield_client import BankShieldClient
    client = BankShieldClient("http://localhost:8000",
                              tenant_id="demo-bank", api_key=None)
    decision = client.score_transaction(
        transaction_id="TXN-1", from_account="ACC-1", to_account="ACC-2",
        amount=75000, channel="upi", beneficiary_added_minutes_ago=20)
    print(decision["decision"], decision["score"])

Synthetic/defensive prototype client. Never send real customer data
to a demo deployment.
"""
from __future__ import annotations

import json
import urllib.request


class BankShieldError(RuntimeError):
    pass


class BankShieldClient:
    def __init__(self, base_url: str = "http://localhost:8000",
                 tenant_id: str = "default-bank",
                 api_key: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.tenant_id = tenant_id
        self.api_key = api_key
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict | None = None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            self.base_url + path, data=data, method=method,
            headers={"Content-Type": "application/json",
                     "X-Tenant-Id": self.tenant_id,
                     **({"X-API-Key": self.api_key} if self.api_key else {})})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                raw = resp.read()
                if resp.headers.get_content_type() == "application/pdf":
                    return raw
                return json.loads(raw or b"{}")
        except urllib.error.HTTPError as exc:
            raise BankShieldError(
                f"{method} {path} -> HTTP {exc.code}: "
                f"{exc.read().decode('utf-8', 'replace')[:300]}") from exc

    def health(self) -> dict:
        return self._request("GET", "/api/v1/health")

    def channels(self) -> dict:
        return self._request("GET", "/api/v1/channels")

    def score_login(self, **event) -> dict:
        return self._request("POST", "/api/v1/events/login", event)

    def score_transaction(self, **event) -> dict:
        return self._request("POST", "/api/v1/transactions/score", event)

    def check_beneficiary(self, **check) -> dict:
        return self._request("POST", "/api/v1/beneficiaries/check", check)

    def alerts(self, status: str | None = None) -> list:
        suffix = f"?status={status}" if status else ""
        return self._request("GET", f"/api/v1/alerts{suffix}")

    def customer_risk_profile(self, account_id: str) -> dict:
        return self._request(
            "GET", f"/api/v1/customers/{account_id}/risk-profile")

    def graph_export(self) -> dict:
        return self._request("GET", "/api/v1/graph/export")

    def incident_report_pdf(self) -> bytes:
        return self._request("GET", "/api/v1/incident/report.pdf")
