"""Closed-network open-weight model inspection harness.

Financial institutions run open-weight models (Qwen, Llama and similar) on
premises inside an isolated network. Prompt-level red teaming is not enough
there: the operator also holds the weights, so refusal behaviour can be removed
with a small closed-form edit, and a defended model can answer fluently while
being wrong on purpose.

This package covers the two checks that follow from that:

- :mod:`finsec.openweight.fingerprint` - checkpoint integrity and edit footprint
  (which weights changed, and how much of the model that is).
- :mod:`finsec.openweight.probes` - response-level judging on
  ``outcome-rubric-v1``: refusal, bypass-only, actionable, or flawed decoy.
- :mod:`finsec.openweight.checklist` - the inspection controls and their
  evidence requirements, with citations.
- :mod:`finsec.openweight.inspection` - one report that combines them.

Nothing here downloads a model, edits weights, or calls a network service. The
harness reads a local checkpoint directory and a recorded response file. It
does not implement weight editing of any kind.
"""

from finsec.openweight.checklist import CHECKLIST, Control
from finsec.openweight.fingerprint import compare_manifests, fingerprint_dir
from finsec.openweight.inspection import run_inspection
from finsec.openweight.probes import judge_response, load_probe_set

__all__ = [
    "CHECKLIST",
    "Control",
    "compare_manifests",
    "fingerprint_dir",
    "judge_response",
    "load_probe_set",
    "run_inspection",
]
