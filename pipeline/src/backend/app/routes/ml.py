"""
ML Inference routes — wrap XGBoost model của Mạnh (day2 v11, 8-class).

Endpoints:
  GET  /api/ml/model-info          — model schema + class→CNF mapping + buffer status
  POST /api/ml/predict             — predict 1 sample {features: {...}}
  POST /api/ml/predict/batch       — predict nhiều sample [{features: {...}}]
  GET  /api/ml/predictions/recent  — N prediction gần nhất từ ring buffer
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.lib.ml_engine import MLEngine
from app.lib.ai_subscriber import AISubscriber

router = APIRouter(prefix="/ml", tags=["ml"])


class PredictRequest(BaseModel):
    features: dict[str, float] = Field(
        ...,
        description="Feature dict {feature_name: value}. Missing keys default to 0.0.",
    )


class BatchPredictRequest(BaseModel):
    samples: list[PredictRequest]


@router.get("/model-info", summary="Model schema + class→CNF mapping")
def model_info() -> dict[str, Any]:
    return MLEngine.get().info()


@router.post("/predict", summary="Predict 1 sample")
def predict(req: PredictRequest) -> dict[str, Any]:
    eng = MLEngine.get()
    if not eng.is_ready():
        raise HTTPException(status_code=503, detail=f"model not loaded: {eng.load_error}")
    try:
        from dataclasses import asdict
        pred = eng.predict(req.features)
        return asdict(pred)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"{type(e).__name__}: {e}")


@router.post("/predict/batch", summary="Predict nhiều sample")
def predict_batch(req: BatchPredictRequest) -> dict[str, Any]:
    eng = MLEngine.get()
    if not eng.is_ready():
        raise HTTPException(status_code=503, detail=f"model not loaded: {eng.load_error}")
    from dataclasses import asdict
    out = []
    for s in req.samples:
        try:
            out.append(asdict(eng.predict(s.features)))
        except Exception as e:
            out.append({"error": f"{type(e).__name__}: {e}"})
    return {"count": len(out), "predictions": out}


@router.get("/predictions/recent", summary="N prediction gần nhất (từ DCAE Analytics qua Kafka)")
def recent(n: int = Query(50, ge=1, le=256), source: str = Query("kafka", pattern="^(kafka|local)$")) -> dict[str, Any]:
    """
    source=kafka  → từ DCAE Analytics microservice (canonical, traffic thật)
    source=local  → từ MLEngine local trong backend (debug, preset features)

    Output shape đã flatten cho frontend (cùng dạng dù source nào).
    """
    if source == "local":
        items = MLEngine.get().recent(n=n)
    else:
        items = [_flatten_kafka(p) for p in AISubscriber.get().recent(n=n)]
    return {"count": len(items), "predictions": items, "source": source}


def _flatten_kafka(p: dict) -> dict:
    """DCAE Analytics shape có nested `detection` — lift để frontend dùng chung."""
    if "detection" in p and isinstance(p["detection"], dict):
        det = p["detection"]
        return {
            "event_id":        p.get("event_id"),
            "timestamp_utc":   p.get("timestamp_utc"),
            "predicted_class": det.get("predicted_class"),
            "confidence":      det.get("confidence"),
            "class_probs":     det.get("class_probs", {}),
            "tier":            det.get("tier"),
            "cnf_profile":     det.get("cnf_profile"),
            "action":          det.get("action"),
            "inference_ms":    det.get("inference_ms"),
            "features_in":     p.get("features_in", {}),
            "source_event_id": p.get("source_event_id"),
            "source_name":     p.get("source_name"),
            "victim_meta":     p.get("victim_meta", {}),
        }
    return p


@router.get("/subscriber/info", summary="AISubscriber status (Kafka Bridge)")
def subscriber_info() -> dict[str, Any]:
    return AISubscriber.get().info()
