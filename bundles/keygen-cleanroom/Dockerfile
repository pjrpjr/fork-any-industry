FROM python:3.12-slim
WORKDIR /app
COPY . /app
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz')"
CMD ["python3", "server.py", "--host", "0.0.0.0", "--port", "8080", "--db", "/tmp/cleanroom.db"]
