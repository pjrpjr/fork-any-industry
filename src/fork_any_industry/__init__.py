"""Fork-AnyIndustry: Zero-dependency clean-room protocol-differential compiler,
active Mealy L* state-machine learner, bidirectional zero-loss migrator, and TCO collapse engine.
"""

from __future__ import annotations

from . import live_kernel, lstar_cleanroom, lstar_protocols, pain_predator

__version__ = "1.0.1"

__all__ = [
    "__version__",
    "live_kernel",
    "lstar_cleanroom",
    "lstar_protocols",
    "pain_predator",
]
