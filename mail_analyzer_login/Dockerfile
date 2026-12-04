FROM python:3.13-alpine

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY app/ .

CMD ["python", "server.py"]
