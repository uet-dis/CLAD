FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir kafka-python-ng==2.2.3
COPY policy_engine.py /app/policy_engine.py
WORKDIR /app
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/policy_engine.py"]
