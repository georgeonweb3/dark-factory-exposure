# Run Instructions

## Build
```bash
docker build -t exposure-stage-1 .
```

## Run
```bash
docker run -d -p 8080:8080 -e PORT=8080 exposure-stage-1
```
