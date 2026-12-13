# ML dataset

## Production training dataset

CyberSentinel Phase 3 uses **Phishing Email Detection** by Kaggle user `subhajournal` (displayed owner: Cyber Cop):

- Dataset page: <https://www.kaggle.com/datasets/subhajournal/phishingemails>
- Kaggle API download: `https://www.kaggle.com/api/v1/datasets/download/subhajournal/phishingemails`
- Upstream file: `Phishing_Email.csv`
- Upstream last updated: 2023-07-06
- Acquired for the current artifact: 2026-08-28
- License reported by the Kaggle API: GNU Lesser General Public License 3.0

Review the upstream dataset page and license before redistribution or commercial use. Raw data and its ZIP archive are ignored by Git and are not redistributed in this repository. Dataset content aggregates email corpora and may contain untrusted text, URLs, HTML-like markup, personal data, or offensive material. CyberSentinel reads it only as text and never renders content or follows links.

Download and extract it manually or with an authenticated/approved Kaggle workflow. From the repository root, Kaggle's public API currently supports:

```bash
mkdir -p backend/data
curl --fail --location \
  https://www.kaggle.com/api/v1/datasets/download/subhajournal/phishingemails \
  --output backend/data/phishingemails.zip
unzip backend/data/phishingemails.zip -d backend/data
```

Availability and authentication requirements are controlled by Kaggle and may change.

## Expected schema and labels

The training command expects:

| CSV column | Meaning |
|---|---|
| `Email Text` | Email/message body |
| `Email Type` | `Safe Email` or `Phishing Email` |

The ingestion layer normalizes labels explicitly:

- `Safe Email` → `0` (benign/legitimate)
- `Phishing Email` → `1` (phishing)

It rejects missing columns, missing labels, unknown labels, and datasets without both classes. Blank text rows are removed. Exact duplicates are detected after deterministic Unicode, case, and whitespace normalization; the first same-label record is retained. Duplicate groups with conflicting labels are ambiguous and are removed entirely before the stratified split.

## Training

From `backend/`:

```bash
python -m app.ml.trainer --show-features
```

Training uses a fixed seed and an 80/20 stratified split. The command writes the trusted model and measured metadata under `app/ml/artifacts/`. Never load a joblib artifact from an untrusted source: Python model deserialization can execute arbitrary code.

## Unit-test fixture

`backend/tests/fixtures/ml_messages.csv` is a small, synthetic, deterministic fixture used only to test ingestion, training, persistence, and inference mechanics. It is not a public research dataset, is not used for the committed production artifact, and its evaluation metrics must not be presented as model quality.
