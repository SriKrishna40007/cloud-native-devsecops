FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50

LABEL org.opencontainers.image.title="Cloud Native DevSecOps"
LABEL org.opencontainers.image.description="Hardened local DevSecOps Python package image"
LABEL org.opencontainers.image.version="0.1.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Apply available Debian security and package updates.
# Clean package metadata and caches from the final image.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && find /usr -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf \
        /usr/local/lib/python3.13/site-packages/pip \
        /usr/local/lib/python3.13/site-packages/pip-*.dist-info \
        /usr/local/lib/python3.13/site-packages/setuptools \
        /usr/local/lib/python3.13/site-packages/setuptools-*.dist-info \
        /usr/local/lib/python3.13/ensurepip \
        /usr/local/bin/pip \
        /usr/local/bin/pip3 \
        /usr/local/bin/pip3.13

COPY --chown=10001:10001 src/devsecops/ /app/devsecops/

USER 10001:10001

CMD ["python", "-c", "import devsecops; print('devsecops package', devsecops.__version__, 'ready')"]
