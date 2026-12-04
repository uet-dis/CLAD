FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
        kafka-python-ng==2.2.3 \
        xgboost==3.2.0 \
        scikit-learn==1.8.0 \
        joblib==1.5.3 \
        numpy==2.4.5

# Bake model artifacts vào image (28 MB, không phải secret)
COPY manh_models/ /app/manh_models/
COPY dcae_analytics.py /app/dcae_analytics.py

WORKDIR /app
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/dcae_analytics.py"]
