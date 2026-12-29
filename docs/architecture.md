# Architecture
Channels -> WAF/rate-limit/RBAC -> login/device + transaction risk engine ->
maker-checker, channel, SIM-swap, velocity, anomaly, mule graph signals ->
explainable Allow/Step-up/Hold/Block -> alerts/cases/SSE/webhooks/incident export.
SQLite is the verified default; Redis velocity and Postgres-ready abstraction are optional.
Multi-tenant isolation scopes decisions, alerts, cases, profiles, velocity and graph.
