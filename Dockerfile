# syntax=docker/dockerfile:1

###############################################################################
# Builder: install the package and its dependencies into an isolated venv.
###############################################################################
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

# Dependencies first for better layer caching.
COPY requirements.txt ./
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml setup.py README.md ./
COPY src ./src
RUN /opt/venv/bin/pip install --no-cache-dir .

###############################################################################
# Runtime: minimal, hardened, non-root image.
###############################################################################
FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Create an unprivileged user (high, fixed UID).
RUN groupadd --gid 10001 websec \
    && useradd --uid 10001 --gid websec --no-create-home --shell /usr/sbin/nologin websec

COPY --from=builder /opt/venv /opt/venv

# Captures are mounted read-only into /data by convention.
WORKDIR /data

USER 10001:10001

ENTRYPOINT ["websec-scanner"]
CMD ["--help"]
