# bankshield-ai v0.5.0 — Phase 3: Multi-Tenant + Channels + SIM-Swap

Phase 3 upgrade of the bankshield-ai defensive bank fraud firewall prototype.

## What's new
- **Multi-tenant bank isolation** — `X-Tenant-Id` scoping across decisions,
  alerts, cases, profiles, velocity counters and mule graph; cross-tenant
  access returns not-found, never another bank's data
- **Payment channel risk profiles** — UPI / IMPS / NEFT / RTGS / card /
  net + mobile banking limits, velocity norms, RTGS call-back signal
- **SIM-swap + device-change signals** — recent SIM/device change,
  SIM+device combo (account-takeover pattern), high-value auto-hold
- **Beneficiary cooling enforcement** — per-channel new-payee window + cap,
  enforced HOLD above the cap until cooling ends
- **Customer risk profile** — rating/KYC/account-age/dormancy score
- **Mule graph export** — JSON nodes/edges + dashboard SVG visualization
- **PDF incident report** — stdlib PDF generator (draft, human review)
- **Python SDK** — stdlib client + example; OpenAPI schema examples

## Verification
- 67 tests passing
- Demo: 1,113 synthetic attack transactions detected from transaction #1,
  100% synthetic amount protected, normal traffic not held/blocked

Synthetic data only. Defensive prototype — not production banking software,
no real bank system connected, no compliance claims.
