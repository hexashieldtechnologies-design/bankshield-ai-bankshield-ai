# API
Base path `/api/v1`. Key endpoints: `GET /health`, `GET /ready`, `GET /config/validate`,
`POST /events/login`, `POST /events/transaction`, alerts, cases, graph export,
incident JSON/Markdown/PDF, SSE `/events/stream`.
Every response carries `X-Request-Id`; errors use `{error:{code,message,request_id,details}}`
while retaining `detail` for compatibility. API v1 is frozen for v0.7: additive changes only.
