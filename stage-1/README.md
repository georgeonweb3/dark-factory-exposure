# Stage 1: Exposure Service

An HTTP service built according to the Exposure Stage 1 specification, written in Python with FastAPI and SQLite.

## Files
- `app.py`: FastAPI application implementing all endpoints, authentication, state management, version/range logic, exposure calculation, and planning policy.
- `Dockerfile`: Container definition with no runtime outbound network access.
- `RUN.md`: Instructions for building and running the service.
- `requirements.txt`: Python dependencies.
