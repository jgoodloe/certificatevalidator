# Base pinned by tag AND digest: rebuilds are reproducible, and Dependabot
# (docker ecosystem) proposes digest bumps when the tag is republished.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Pull in Debian security patches that the base image hasn't shipped yet;
# the release pipeline's CVE gate blocks on fixable OS CVEs otherwise.
RUN apt-get update \
    && apt-get -y upgrade \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Refresh pip's vendored packages (certifi/urllib3/setuptools copies are what
# scanners usually flag) before installing anything.
RUN pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1" wheel

# Hashed lockfile compiled from requirements.in (see its header). The install
# runs in --require-hashes mode, so every wheel is verified against the lock.
COPY requirements.txt .
RUN pip install --no-cache-dir --require-hashes -r requirements.txt

COPY main.py .

# The app is stateless: it reads /trust (mounted read-only) and writes
# nothing, so it can run as a fixed non-root identity with no entrypoint
# or chown machinery.
RUN groupadd --system --gid 10001 validator \
    && useradd --system --uid 10001 --gid 10001 \
       --home-dir /app --shell /usr/sbin/nologin validator
USER 10001:10001

EXPOSE 8000

# No curl in slim: probe with the stdlib instead.
HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/healthz', timeout=5).status == 200 else 1)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
