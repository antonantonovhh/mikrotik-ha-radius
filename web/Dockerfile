FROM python:3.12-slim

WORKDIR /app
COPY radius_core.py server.py ./
COPY static ./static

ENV PORTAL_HOST=0.0.0.0 \
    PORTAL_PORT=8090 \
    PYTHONUNBUFFERED=1

EXPOSE 8090

CMD ["python", "server.py"]
