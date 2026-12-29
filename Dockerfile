FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY demo.py load_test.py pyproject.toml README.md LICENSE .
RUN useradd -m bankshield && mkdir -p /app/data && chown -R bankshield /app
USER bankshield
ENV BANKSHIELD_DB=/app/data/bankshield.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/api/v1/health')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
