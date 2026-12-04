"""
ML Engine — XGBoost DDoS detector (model của Mạnh, day2 v11)

Schema:
  Input  : 42 features (CICFlowMeter-style + 12 engineered)
  Output : 8 classes — BENIGN | LDAP | MSSQL | NetBIOS | Portmap | Syn | UDP | UDPLag

Mapping class → CNF mitigation profile (theo decision 2026-05-17):
  BENIGN                              → tier 0, no CNF
  LDAP | MSSQL | NetBIOS | Portmap | UDP → tier 3 (MITIGATE), cnf-scrubber (reflection)
  Syn                                 → tier 3 (MITIGATE), cnf-scrubber (SYN proxy)
  UDPLag                              → tier 4 (ISOLATE),  cnf-blackhole
"""
from __future__ import annotations

import os
import time
import uuid
from collections import deque
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Optional

import joblib
import numpy as np
import xgboost as xgb


MODEL_DIR = Path(os.environ.get("ML_MODEL_DIR", "/app/manh_models"))

CLASS_TO_CNF: dict[str, dict] = {
    "BENIGN":  {"tier": 0, "cnf_profile": None,            "action": "MONITOR"},
    "LDAP":    {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "MSSQL":   {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "NetBIOS": {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Portmap": {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDP":     {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "Syn":     {"tier": 3, "cnf_profile": "cnf-scrubber",  "action": "MITIGATE"},
    "UDPLag":  {"tier": 4, "cnf_profile": "cnf-blackhole", "action": "ISOLATE"},
}

RING_BUFFER_SIZE = 256


@dataclass
class Prediction:
    event_id:        str
    timestamp_utc:   str
    predicted_class: str
    confidence:      float
    class_probs:     dict
    tier:            int
    cnf_profile:     Optional[str]
    action:          str
    inference_ms:    float
    features_in:     dict = field(default_factory=dict)


class MLEngine:
    """Singleton — load model một lần, infer thread-safe."""

    _instance: Optional["MLEngine"] = None
    _lock = RLock()

    @classmethod
    def get(cls) -> "MLEngine":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def __init__(self):
        self.booster: Optional[xgb.Booster] = None
        self.label_encoder = None
        self.feature_names: list[str] = []
        self.classes: list[str] = []
        self.model_version: str = "xgb_day2_v11"
        self.loaded_at: Optional[str] = None
        self.load_error: Optional[str] = None
        self._ring: deque[Prediction] = deque(maxlen=RING_BUFFER_SIZE)

        try:
            self._load()
        except Exception as e:
            self.load_error = f"{type(e).__name__}: {e}"

    def _load(self):
        model_path = MODEL_DIR / "xgb_day2_v11_model.ubj"
        feats_path = MODEL_DIR / "xgb_day2_v11_features.pkl"
        le_path    = MODEL_DIR / "xgb_day2_v11_le.pkl"

        for p in (model_path, feats_path, le_path):
            if not p.exists():
                raise FileNotFoundError(f"missing model artifact: {p}")

        booster = xgb.Booster()
        booster.load_model(str(model_path))
        self.booster = booster

        self.feature_names = list(joblib.load(feats_path))
        self.label_encoder = joblib.load(le_path)
        self.classes = [str(c) for c in self.label_encoder.classes_]

        self.loaded_at = datetime.now(timezone.utc).isoformat()

    def is_ready(self) -> bool:
        return self.booster is not None and bool(self.classes)

    def info(self) -> dict:
        return {
            "model_version":   self.model_version,
            "loaded":          self.is_ready(),
            "loaded_at":       self.loaded_at,
            "load_error":      self.load_error,
            "num_features":    len(self.feature_names),
            "feature_names":   self.feature_names,
            "num_classes":     len(self.classes),
            "classes":         self.classes,
            "class_to_cnf":    CLASS_TO_CNF,
            "model_dir":       str(MODEL_DIR),
            "ring_buffer_size": RING_BUFFER_SIZE,
            "ring_current":    len(self._ring),
        }

    def predict(self, features: dict) -> Prediction:
        if not self.is_ready():
            raise RuntimeError(f"model not loaded: {self.load_error}")

        t0 = time.perf_counter()
        x = np.array(
            [float(features.get(name, 0.0)) for name in self.feature_names],
            dtype=np.float32,
        ).reshape(1, -1)

        dm = xgb.DMatrix(x, feature_names=self.feature_names)
        with self._lock:
            probs = self.booster.predict(dm)[0]

        best_idx = int(np.argmax(probs))
        best_cls = self.classes[best_idx]
        mapping  = CLASS_TO_CNF.get(best_cls, {"tier": 0, "cnf_profile": None, "action": "UNKNOWN"})

        ms = (time.perf_counter() - t0) * 1000.0
        pred = Prediction(
            event_id        = str(uuid.uuid4()),
            timestamp_utc   = datetime.now(timezone.utc).isoformat(),
            predicted_class = best_cls,
            confidence      = float(probs[best_idx]),
            class_probs     = {self.classes[i]: float(p) for i, p in enumerate(probs)},
            tier            = int(mapping["tier"]),
            cnf_profile     = mapping["cnf_profile"],
            action          = mapping["action"],
            inference_ms    = ms,
            features_in     = features,
        )
        with self._lock:
            self._ring.append(pred)
        return pred

    def recent(self, n: int = 50) -> list[dict]:
        with self._lock:
            items = list(self._ring)[-n:]
        return [asdict(p) for p in reversed(items)]
