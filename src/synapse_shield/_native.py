"""
Native PyO3 error handling helper for Synapse Shield.
Resolves pyo3_runtime.PanicException dynamically so Rust panics (which derive from
BaseException under PyO3 unwind) are caught and handled alongside Exception.
Bare BaseException is never caught (KeyboardInterrupt/SystemExit still propagate).
"""

import logging
import sys
from typing import Tuple, Type

logger = logging.getLogger(__name__)

try:
    from . import synapse_core_rs
except ImportError:
    try:
        import synapse_core_rs
    except ImportError:
        synapse_core_rs = None


class _NeverMatchingPanic(BaseException):
    """Never-matching fallback when pyo3_runtime.PanicException is not present."""
    pass


# 1. Resolve PanicException from synapse_core_rs export
_panic_cls = getattr(synapse_core_rs, "PanicException", None)

# 2. Fall back to pyo3_runtime module if available
if _panic_cls is None or not (isinstance(_panic_cls, type) and issubclass(_panic_cls, BaseException)):
    _pyo3_rt = sys.modules.get("pyo3_runtime")
    if _pyo3_rt is not None:
        _panic_cls = getattr(_pyo3_rt, "PanicException", None)

# 3. Fall back to never-matching class
if _panic_cls is None or not (isinstance(_panic_cls, type) and issubclass(_panic_cls, BaseException)):
    if synapse_core_rs is not None:
        logger.warning(
            "[Synapse Shield] Native Rust core loaded but PanicException could not be resolved from "
            "synapse_core_rs or pyo3_runtime; falling back to internal placeholder."
        )
    _panic_cls = _NeverMatchingPanic

PanicException: Type[BaseException] = _panic_cls
NATIVE_ERRORS: Tuple[Type[BaseException], ...] = (Exception, PanicException)


def record_native_fallback(site: str) -> None:
    """Increment the native fallback Prometheus counter when metrics are enabled."""
    try:
        from . import metrics
    except ImportError:
        return
    if metrics.METRICS_ENABLED and metrics.synapse_native_fallback_total is not None:
        metrics.synapse_native_fallback_total.labels(site=site).inc()
