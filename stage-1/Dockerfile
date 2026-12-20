FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi==0.110.0 uvicorn==0.28.0 pydantic==2.6.4

COPY app.py /app/app.py

EXPOSE 8080

CMD ["python", "-c", "import os, uvicorn; port = int(os.environ.get('PORT', 8080)); uvicorn.run('app:app', host='0.0.0.0', port=port)"]
