# Quickstart
Synthetic-data defensive prototype. No real bank system is connected.
```bash
pip install -r requirements.txt
bankshield config-check
bankshield demo
bankshield serve --host 127.0.0.1 --port 8000
```
Without installing the package: `uvicorn app.main:app --port 8000`, then open `/` and `/docs`.
Docker: `docker compose up --build`.
