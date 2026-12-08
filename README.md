# NoPII

[![PyPI version](https://img.shields.io/pypi/v/nopii.svg)](https://pypi.org/project/nopii/)
[![Python versions](https://img.shields.io/pypi/pyversions/nopii.svg)](https://pypi.org/project/nopii/)
[![CI](https://github.com/ay-mich/nopii/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ay-mich/nopii/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/ay-mich/nopii/blob/v0.1.5/LICENSE)

Find and mask sensitive values before you share a CSV, export a report, or hand a dataset to another team. NoPII runs locally as a Python CLI and SDK.

- **Inspect what was detected.** Find emails, phone numbers, and other identifiers with confidence scores and locations.
- **Apply a consistent policy.** Use YAML to choose how matches are masked, redacted, hashed, or otherwise transformed. Run the same policy from the CLI or Python.
- **Review what changed.** Compare results and generate an audit report. Configure whether that report includes sample values.

![NoPII detects two email addresses in a synthetic CSV and shows confidence and position](https://raw.githubusercontent.com/ay-mich/nopii/v0.1.5/docs/demo/scan.png)

[Examples](https://github.com/ay-mich/nopii/tree/v0.1.5/examples/) · [API reference](https://ay-mich.github.io/nopii/nopii.html) · [Changelog](https://github.com/ay-mich/nopii/blob/v0.1.5/CHANGELOG.md)

**CLI walkthrough**

![Detect synthetic emails; Mask matches and write an audit; Inspect the masked file; Build an HTML report](https://raw.githubusercontent.com/ay-mich/nopii/v0.1.5/docs/demo/terminal-demo.gif)

## Try it

Install with Python 3.12 or newer.

```bash
pip install nopii
```

```python
from nopii import NoPIIClient

text, findings = NoPIIClient().transform_text("Contact alice@example.com.")
print(text)  # Contact *****@example.com.
```

## What you can build with it

- **File and DataFrame workflows.** Stream CSV and text scans, or use pandas for column-based processing and additional tabular formats.
- **Custom detection.** Tune confidence thresholds, add regex patterns, or implement the `BaseDetector` interface.
- **Repeatable transformations.** Validate YAML policies and apply rules or dataset-specific exceptions. Available actions include masking, redaction, hashing, tokenisation, and nullification.
- **Audit and review.** Inspect JSON audit data, render HTML or Markdown reports, and review how the policy handled detected findings.

## Optional dependencies

The base package handles text and CSV scans. Install the pandas extra for DataFrames, CLI file transformations, and other tabular formats.

```bash
# DataFrames and tabular file operations
pip install "nopii[pandas]"

# Optional reporting dependencies, including Plotly
pip install "nopii[report-html]"
```

Parquet and modern Excel files require compatible pandas engines such as `pyarrow` and `openpyxl`.

## Quick Start

### CLI Usage

The commands below use a synthetic CSV. Install `nopii[pandas]` for `transform` and `diff`.

```bash
printf 'email\nalice@example.com\n' > data.csv

# Scan: Detect PII without modifying data
# Outputs findings with confidence scores and locations
nopii scan data.csv --format json --output scan_results.json

# Transform: Apply the default policy and write an audit report
nopii transform data.csv transformed_data.csv --audit-report audit.json

# Report: Render audit metrics and finding counts as HTML
nopii report audit.json --format html --output report.html

# Diff: Compare the original and transformed files
nopii diff data.csv transformed_data.csv

# Create and validate a policy
nopii policy create new_policy.yaml --default-action redact
nopii policy validate new_policy.yaml
```

![NoPII writes a masked CSV and an audit report, then displays the masked CSV](https://raw.githubusercontent.com/ay-mich/nopii/v0.1.5/docs/demo/mask-and-audit.png)

`nopii scan` exits with `0` when there are no findings and `1` when it finds PII or encounters a scan error. Check the error output to distinguish those cases. `no-pii` is an alias for `nopii`.

### Handling scan and audit output

Scan tables and diffs can show original values. Use `nopii scan --format json` or `--format csv` without `--show-samples` to omit sample values from scan findings. The default transform policy includes original and transformed samples in audit JSON. Set `reporting.store_samples: 0` in your policy to omit those samples and use `nopii --policy policy.yaml transform ...` to apply it. Review generated files before sharing them.

### Python SDK / Core

The SDK provides two levels of access: low-level core classes for fine-grained control and a high-level client for quick operations.

#### Core Classes (Low-level API)

Use Scanner and Transform classes directly when you need precise control over detection and transformation:

```python
from nopii.core.scanner import Scanner
from nopii.core.transform import Transform
from nopii.policy.loader import create_default_policy, load_policy

# Load policy (default or custom YAML)
policy = create_default_policy()  # or load_policy("policy.yaml")

# Scanner: Detect PII without modifying data
# Returns list of Finding objects with location, confidence, and PII type
scanner = Scanner(policy)
findings = scanner.scan_text("Contact john@example.com or 555-123-4567")
print(f"Found {len(findings)} findings")

# Transform: Apply policy actions (mask, redact, hash) to PII
# Returns tuple of (cleaned_text, findings_list)
transformer = Transform(policy)
transformed_text, findings = transformer.transform_text("Contact john@example.com or 555-123-4567")
print(f"Transformed: {transformed_text}")

# DataFrame operations (requires pandas extra)
import pandas as pd
df = pd.DataFrame({"email": ["john@example.com"], "phone": ["555-123-4567"]})

# Scan entire DataFrame, get detailed results per column
scan_result = scanner.scan_dataframe(df, dataset_name="contacts")

# Transform DataFrame, get cleaned data + comprehensive audit report
df_transformed, audit_report = transformer.transform_dataframe(df, dataset_name="contacts")
print(f"Coverage: {audit_report.coverage_score:.1%}, Risk: {audit_report.residual_risk}")
```

#### High-Level Client (Quick Operations)

Use `NoPIIClient` for simple, one-line operations with sensible defaults:

```python
from nopii.sdk import NoPIIClient

client = NoPIIClient()

# Scan text
findings = client.scan_text("Contact john@example.com")
print(f"Found {len(findings)} PII items")

# Transform text
transformed_text, findings = client.transform_text("Contact john@example.com")
print(transformed_text)  # "Contact ****@example.com"
```

### DataFrame Processing

```python
import pandas as pd
from nopii.core.scanner import Scanner
from nopii.core.transform import Transform
from nopii.policy.loader import create_default_policy

policy = create_default_policy()
scanner = Scanner(policy)
transformer = Transform(policy)

# Load and process data
df = pd.read_csv("customer_data.csv")
scan_result = scanner.scan_dataframe(df, dataset_name="customers")
transformed_df, audit = transformer.transform_dataframe(df, dataset_name="customers")

# Review results
print(f"Processed {len(df)} rows, coverage: {audit.coverage_score:.1%}")
print(f"PII types found: {[f.type for f in scan_result.findings]}")
print(f"Columns affected: {audit.summary_stats['affected_columns']}")
```

### Performance & Streaming

The CLI and SDK stream `.csv`, `.txt`, and `.md` scans row by row or line by line. Findings accumulate in memory. JSON and Parquet scans and the CLI `transform` command load tabular data into memory with pandas.

## Policy Configuration (YAML)

```yaml
name: my_policy
version: "1"
default_action: mask
thresholds:
  min_confidence: 0.7
reporting:
  store_samples: 0
rules:
  - match: email
    action: mask
    options:
      mask_char: "*"
  - match: phone
    action: redact
  - match: ssn
    action: hash
    options:
      algorithm: sha256
exceptions: []
```

### Rule Options Validation

Policy rule `options` are validated based on the rule `action`:

- mask
  - `mask_char`: string
  - `preserve_first`: integer
  - `preserve_last`: integer
- hash
  - `algorithm`: one of `md5`, `sha1`, `sha256`, `sha512`
  - `max_length`: integer
- tokenize
  - `token_length`: integer

Invalid or mismatched types will be reported by `PolicyValidator` as errors when loading/validating a policy.

## Contributing

See [CONTRIBUTING.md](https://github.com/ay-mich/nopii/blob/v0.1.5/CONTRIBUTING.md) for development setup, [SECURITY.md](https://github.com/ay-mich/nopii/blob/v0.1.5/SECURITY.md) for private vulnerability reporting, and [docs/RELEASING.md](https://github.com/ay-mich/nopii/blob/v0.1.5/docs/RELEASING.md) for the release process.

## License

This project is licensed under the Apache License, Version 2.0 - see the [LICENSE](https://github.com/ay-mich/nopii/blob/v0.1.5/LICENSE) file for details.
