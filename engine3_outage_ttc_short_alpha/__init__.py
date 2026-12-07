"""引擎三：全球云/大模型宕机、降价与 TTC 失血金融做空雷达 (`engine3_outage_ttc_short_alpha`)."""
from .outage_ttc_radar import (
    CLOUD_STATUS_FEEDS,
    LLM_PROBE_ENDPOINTS,
    TTC_PUBLIC_TARGETS,
    measure_ttc_amplification,
    run_outage_ttc_sweep,
)

__all__ = [
    "CLOUD_STATUS_FEEDS",
    "LLM_PROBE_ENDPOINTS",
    "TTC_PUBLIC_TARGETS",
    "measure_ttc_amplification",
    "run_outage_ttc_sweep",
]
