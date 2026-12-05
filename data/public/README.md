# Public authentication/API validation data

This directory is intentionally empty of downloaded data. The validation
adapter (`scripts/validate_public_dataset.py`) has no network code and accepts
only a local file that the researcher has independently cleared for research
use and redistribution within the lab.

Before running an external-data check:

1. Obtain the dataset from its official provider.
2. Record the provider URL, version, access date, data dictionary, and exact
   license/research-use terms in the experiment manifest.
3. Remove credentials, tokens, direct identifiers, and any fields that cannot
   be legally processed.
4. Copy the file locally outside Git when the terms prohibit redistribution.
5. Run a chronological, not random, split:

```powershell
python scripts/validate_public_dataset.py `
  --input C:\approved-data\events.csv `
  --label-column label `
  --timestamp-column timestamp `
  --source-id "provider/dataset@version" `
  --license "paste the provider's applicable license or terms" `
  --domain authentication `
  --output results/public_validation/authentication.json
```

The output is **not** merged with synthetic mock-lab metrics. It is reported as
offline external evidence with its own SHA-256, license metadata, time split,
and limitations. No public dataset should be downloaded automatically by this
repository.
