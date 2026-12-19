"""Real-Time SOC Threat Detection Dashboard (synthetic, defensive only)."""
from .detection import Alert, detect, evaluate
from .generator import generate_events

__all__ = ["Alert", "detect", "evaluate", "generate_events"]
