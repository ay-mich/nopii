# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Preserve intentional `None` and empty-string outputs for `nullify` across `Transform` (`transform_text`, `transform_text_with_report`, `transform_dict`, `transform_dataframe`) and `SDKTransform.test_transformer` instead of falling back to unmodified PII.
- Fail closed to the registered `redact` transformer in `Transform._apply_transformation` when any transformer fails (`success=False`) or raises an exception.

## [0.2.0] - 2026-12-12

### Changed

- **Breaking**: Rename the project, PyPI distribution, Python package, and CLI from `nopii` to `palla` (`pip install palla`, `import palla`, `palla ...`).
- **Breaking**: Rename the high-level SDK client from `NoPIIClient` to `PallaClient` and move the default CLI configuration directory from `~/.nopii` to `~/.palla`.
- **Breaking**: Remove the legacy `no-pii` CLI script alias in favor of `palla`.
- Update repository URLs, documentation, examples, release guides, and terminal demo visuals for Palla.

## [0.1.5] - 2026-12-09

### Security

- Refresh locked development and optional reporting dependencies and require WeasyPrint 70 or newer in the `report-html` extra.

### Fixed

- Fix `nopii policy test` `ImportError` (`TRANSFORM` -> `Transform`) and unescape literal `\n` sequences across CLI output.
- Guard optional `pandas` imports and `DataFrame` checks in CLI diff and SDK modules.
- Clean up leftover rename text in reporting templates, coverage docstrings, core/SDK docstrings, and `README.md`.
- Resolve Bandit `nosec` comment warnings, mypy untyped `__init__` notes, and stale `vulture` whitelist entries.

## [0.1.4] - 2026-09-05

### Fixed

- Honor explicit zero confidence thresholds in core scanning.
- Apply SDK confidence thresholds during scanning so findings, coverage, and metadata remain consistent.

### Changed

- Share detector-match normalization and coverage calculations across scan formats.
- Support custom object detector matches in streaming scans.
- Add regression coverage for thresholds, input formats, custom matches, and policy coverage.

## [0.1.3] - 2025-10-22

### Changed

- Keep distribution name as `nopii` and update documentation URL to GitHub Pages.

## [0.1.2] - 2025-10-22

### Changed

- Update documentation URL and package release metadata.

## [0.1.1] - 2025-10-22

### Fixed

- Update GitHub Pages docs workflow to install the `pandas` optional extra.

## [0.1.0] - 2025-10-22

### Added

#### Core Features

- **PII Detection Engine**: Detection for emails, phone numbers, credit cards, SSNs, IP addresses, URLs, names, addresses, dates of birth, and driver's licenses
- **Custom Detectors**: Extensible detector framework (`BaseDetector`) for custom PII types
- **Transformation Engine**: Multiple strategies including masking, hashing, tokenization, redaction, and nullification
- **Policy Management System**: YAML-based configuration with rule validation (`PolicyValidator`) and exception handling
- **Coverage Scoring**: Measure detection effectiveness, policy coverage, and residual risk
- **Audit Reporting**: HTML, Markdown, and JSON audit reports on PII findings and transformations

#### Streaming

- **Streaming Scan**: CSV and text files are scanned in a streaming fashion (line/row-by-row) to handle large inputs without loading them entirely into memory. CLI and SDK prefer streaming for these formats.

#### CLI Interface

- `nopii scan` - Scan files for PII with configurable output formats
- `nopii transform` - Transform PII from files with various strategies
- `nopii report` - Generate comprehensive coverage and audit reports
- `nopii diff` - Compare files to identify differences after transformation
- `nopii policy` - Validate and manage policy configurations

#### Python SDK

- **NoPIIClient**: High-level client for scanning, transforming, and reporting
- **SDKScanner / Scanner**: Programmatic PII detection with confidence scoring
- **SDKTransform / Transform**: Text, dictionary, file, and DataFrame transformation with multiple strategies
- **SDKPolicy**: Dynamic policy loading, manipulation, and validation
- **Core Models**: Structured representation of policies, findings, scan results, and audit reports

#### Data Integration

- **Pandas Integration**: DataFrame operations for scanning and transformation (optional `pandas` extra)

#### Quality Assurance & Dependencies

- Test suite with `pytest` and `pytest-cov`, type checking with `mypy`, linting/formatting with `ruff`, security scanning with `bandit`, dead-code checks with `vulture`, and `pre-commit` hooks
- **Core dependencies**: `click`, `pyyaml`, `pydantic`, `jinja2`, `rich`, `typing-extensions`
- **Optional extras**: `pandas` (`pandas`, `numpy`), `report-html` (`plotly`, `kaleido`, `weasyprint`)

---

## Release & Support Policy

- See [docs/RELEASING.md](docs/RELEASING.md) for the release checklist and Trusted Publishing workflow.
- **Current Release**: Full support with bug fixes and security updates.
- **Previous Minor**: Security updates only.

For detailed information about each release, see the [GitHub Releases](https://github.com/ay-mich/palla/releases) page.
