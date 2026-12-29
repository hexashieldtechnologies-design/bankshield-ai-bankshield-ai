# API stability freeze — v0.7
`/api/v1` request/response fields are frozen for the Phase 3 final line.
Allowed: new optional fields/endpoints. Breaking changes require `/api/v2`.
Package publishing is prepared via `pyproject.toml` but not published to PyPI in v0.7;
publish only after the v1.0 stability review.
