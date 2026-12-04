"""
ONAP Deploy Tool — FastAPI Backend
Config via environment variables or .env file

Scope: A&AI + MultiCloud K8s + Policy + DCAE VES.
SDC/SO/SDNC/CDS settings removed — tool no longer touches those components.
"""
from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    # ── ONAP Cluster ──────────────────────────────────────────────────────────
    onap_node_ip: str = "10.10.6.231"

    # NodePorts (kept components only)
    aai_port: int     = 30233
    aai_sparky_port: int = 30220
    dcae_ves_port: int = 30417   # VES Collector — closed-loop input
    multicloud_port: int = 30291
    multicloud_k8s_port: int = 30498
    policy_port: int      = 30764  # Legacy (no NodePort)
    policy_api_port: int  = 30769  # policy-api NodePort (created by onap-tools)
    policy_pap_port: int  = 30770  # policy-pap NodePort (created by onap-tools)
    kafka_ext_port: int = 30493    # Kafka External Bootstrap

    # ── ONAP Credentials ─────────────────────────────────────────────────────
    aai_user: str     = "AAI"
    aai_password: str = "AAI"

    policy_user: str     = "policyadmin"
    policy_password: str = "zb!XztG34"

    # ── HTTP Client ───────────────────────────────────────────────────────────
    http_timeout: float = 30.0
    http_retries: int   = 3

    # ── App ───────────────────────────────────────────────────────────────────
    backend_port: int   = 8000
    frontend_url: str   = "http://localhost:5173"
    debug: bool         = False

    # ── Redis (for ARQ task queue) ────────────────────────────────────────────
    redis_url: str      = "redis://localhost:6379"

    # ── K8s ──────────────────────────────────────────────────────────────────
    k8s_namespace: str  = "onap"
    kubeconfig: str     = ""  # empty = in-cluster or default ~/.kube/config

    # ── Persistence ──────────────────────────────────────────────────────────
    # Mount a Docker volume / K8s PVC here to persist data across restarts
    data_dir: str       = "./data"


@lru_cache
def get_settings() -> Settings:
    return Settings()
