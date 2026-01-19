# Stage 1: Builder
FROM python:3.11-slim as builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt .

RUN pip install --upgrade pip && \
    pip install --no-cache-dir --target /app/deps -r requirements.txt

# Stage 2: Runner
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies required for WeasyPrint (Pango, Cairo, etc.)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 \
    libpangoft2-1.0-0 \
    libcairo2 \
    libgdk-pixbuf-2.0-0 \
    shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

# Copy dependencies from builder
COPY --from=builder /app/deps /usr/local/lib/python3.11/site-packages

# Copy Application Code
COPY src/ /app/src/
COPY templates/ /app/templates/
COPY rules.yaml /app/rules.yaml

# Create directories for input and output
RUN mkdir -p /app/input /app/output

# Set PYTHONPATH
ENV PYTHONPATH=/app

# Default Entrypoint
ENTRYPOINT ["python", "src/main.py"]
CMD ["--help"]
