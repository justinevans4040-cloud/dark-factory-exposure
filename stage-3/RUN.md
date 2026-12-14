# Exposure stage 3

Build and run (maps host port 8080; set any free host port as needed):

```bash
docker build -t exposure-stage3 .
docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-stage3-data:/data exposure-stage3
```

Health check: `GET http://127.0.0.1:8080/health` returns `200`.
