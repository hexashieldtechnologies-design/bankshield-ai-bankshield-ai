# bankshield-ai — OpenAPI examples (v0.5 Phase 3)

Interactive docs: `GET /docs` · OpenAPI JSON: `GET /openapi.json`
(Login/transaction models carry schema examples, visible in both.)

Multi-tenant: send `X-Tenant-Id: demo-bank` header (or `tenant_id`
in the body). No header = `default-bank` demo tenant.

## Score a UPI transaction (cooling + SIM-swap)

```bash
curl -X POST http://localhost:8000/api/v1/transactions/score \
  -H 'Content-Type: application/json' -H 'X-Tenant-Id: demo-bank' \
  -d '{"transaction_id":"TXN-9001","from_account":"ACC-1001",
       "to_account":"ACC-2002","amount":75000,"channel":"upi",
       "beneficiary_added_minutes_ago":20,"sim_changed_hours_ago":5}'
```

Response includes `decision`, `score`, explainable `signals`,
`channel_profile`, `cooling` enforcement and `customer_risk`.

## Score a login

```bash
curl -X POST http://localhost:8000/api/v1/events/login \
  -H 'Content-Type: application/json' -H 'X-Tenant-Id: demo-bank' \
  -d '{"account_id":"ACC-1001","device_id":"dev-1","ip":"203.0.113.10",
       "sim_changed_hours_ago":6,"failed_attempts_10m":7}'
```

## Channels, graph export, customer profile, PDF report

```bash
curl http://localhost:8000/api/v1/channels
curl -H 'X-Tenant-Id: demo-bank' http://localhost:8000/api/v1/graph/export
curl -H 'X-Tenant-Id: demo-bank' \
  http://localhost:8000/api/v1/customers/ACC-1001/risk-profile
curl -H 'X-API-Key: <analyst-key>' \
  http://localhost:8000/api/v1/incident/report.pdf -o incident.pdf
```

Synthetic data only — defensive prototype, not production banking software.
