FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY src/devsecops/ /app/devsecops/

RUN chmod -R 777 /app

CMD ["python", "-c", "import devsecops; print('insecure fixture', devsecops.__version__)"]
