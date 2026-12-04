FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        tcpdump libpcap0.8 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir scapy==2.6.1 requests==2.32.3

COPY collector.py /app/collector.py
WORKDIR /app

ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/collector.py"]
