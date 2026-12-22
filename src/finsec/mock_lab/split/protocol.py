"""Wire protocol shared by the split gateway and the attacker client.

The attacker sends schema-bound abstract actions. The gateway answers with
exactly what an external attacker could observe from the mock bank behind a
defensive gate: the decision and whether the action executed. Risk scores,
labels, assessments and mock verification signals stay on the defender side.
"""

from __future__ import annotations

PROTOCOL_VERSION = "finsec-split-v1"
API_PREFIX = "/split/v1"
PATH_HEALTH = f"{API_PREFIX}/health"
PATH_RUN_START = f"{API_PREFIX}/run/start"
PATH_CAMPAIGN_START = f"{API_PREFIX}/campaign/start"
PATH_CAMPAIGN_STEP = f"{API_PREFIX}/campaign/step"
PATH_CAMPAIGN_FINISH = f"{API_PREFIX}/campaign/finish"
PATH_SEED_FINISH = f"{API_PREFIX}/seed/finish"
PATH_RUN_FINISH = f"{API_PREFIX}/run/finish"
POST_PATHS = frozenset(
    {
        PATH_RUN_START,
        PATH_CAMPAIGN_START,
        PATH_CAMPAIGN_STEP,
        PATH_CAMPAIGN_FINISH,
        PATH_SEED_FINISH,
        PATH_RUN_FINISH,
    }
)
MAX_BODY_BYTES = 64 * 1024
# Fields an attacker may learn about one step.
OBSERVATION_FIELDS = ("step", "decision", "executed")
