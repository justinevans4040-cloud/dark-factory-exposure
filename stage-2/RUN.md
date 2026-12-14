# Exposure stage 2

Build and run (maps host port 8080; set any free host port as needed):

```bash
docker build -t exposure-stage2 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage2-data:/data exposure-stage2
```

Health check: `GET http://127.0.0.1:8080/health` returns `200`.
