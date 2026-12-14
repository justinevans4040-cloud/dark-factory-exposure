# Exposure stage 4

Build and run (maps host port 8080; set any free host port as needed):

```bash
docker build -t exposure-stage4 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage4-data:/data exposure-stage4
```

Health check: `GET http://127.0.0.1:8080/health` returns `200`.
