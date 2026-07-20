"""OpenCode adapter for PatchEval."""

from .dataset import CVERecord, load_dataset
from .opencode_runner import OpenCodeRunner

try:
    from .single_runner import run_single_cve
except ModuleNotFoundError:
    run_single_cve = None

try:
    from .batch_runner import run_batch_cves
except ModuleNotFoundError:
    run_batch_cves = None

__all__ = ["CVERecord", "OpenCodeRunner", "load_dataset", "run_single_cve", "run_batch_cves"]
