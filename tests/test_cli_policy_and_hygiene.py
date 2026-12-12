"""Regression tests for CLI policy commands, formatting hygiene, optional pandas, and reporting."""

import csv
import json
from datetime import datetime
from pathlib import Path

from click.testing import CliRunner

import palla.sdk.client as sdk_client_mod
import palla.sdk.transform as sdk_transform_mod
from palla.cli.commands.diff import save_diff_results
from palla.cli.main import cli
from palla.core.models import AuditReport, ScanResult
from palla.reporting.generators import HTMLReportGenerator, MarkdownReportGenerator
from palla.sdk import PallaClient
from palla.sdk.transform import SDKTransform


def test_cli_policy_lifecycle(tmp_path: Path):
    policy_path = tmp_path / "policy.yaml"
    runner = CliRunner()

    create_res = runner.invoke(
        cli,
        [
            "policy",
            "create",
            str(policy_path),
            "--name",
            "ci_policy",
            "--default-action",
            "mask",
        ],
    )
    assert create_res.exit_code == 0
    assert policy_path.exists()

    validate_res = runner.invoke(cli, ["policy", "validate", str(policy_path)])
    assert validate_res.exit_code == 0
    assert "Policy is valid" in validate_res.output

    for fmt in ("table", "json", "yaml"):
        inspect_res = runner.invoke(
            cli, ["policy", "inspect", str(policy_path), "--format", fmt]
        )
        assert inspect_res.exit_code == 0
        assert "\\n" not in inspect_res.output

    test_res = runner.invoke(
        cli,
        ["policy", "test", str(policy_path), "Email alice@example.com"],
    )
    assert test_res.exit_code == 0
    assert "Transformation Results" in test_res.output
    assert "Transformed:" in test_res.output
    assert "\\n" not in test_res.output


def test_cli_outputs_have_no_escaped_newlines(tmp_path: Path):
    runner = CliRunner()

    clean_txt = tmp_path / "clean.txt"
    clean_txt.write_text("Nothing sensitive here.", encoding="utf-8")
    scan_res = runner.invoke(cli, ["scan", str(clean_txt)])
    assert scan_res.exit_code == 0
    assert "\\n" not in scan_res.output

    audit_path = tmp_path / "audit.json"
    audit_path.write_text(
        json.dumps(
            {
                "job_name": "hygiene_job",
                "timestamp": "2026-01-01T00:00:00Z",
                "coverage_score": 1.0,
                "residual_risk": 0.0,
                "findings_by_type": {"email": 1},
            }
        ),
        encoding="utf-8",
    )
    report_out = tmp_path / "report.md"
    report_res = runner.invoke(
        cli,
        ["report", str(audit_path), "--format", "markdown", "-o", str(report_out)],
    )
    assert report_res.exit_code == 0
    assert "\\n" not in report_res.output

    orig_csv = tmp_path / "orig.csv"
    trans_csv = tmp_path / "trans.csv"
    orig_csv.write_text("email\nalice@example.com\n", encoding="utf-8")
    trans_csv.write_text("email\n*****@example.com\n", encoding="utf-8")

    transformed_out = tmp_path / "transformed.csv"
    transform_res = runner.invoke(
        cli, ["transform", str(orig_csv), str(transformed_out)]
    )
    assert transform_res.exit_code == 0
    assert "Transformation Summary" in transform_res.output
    assert "\\n" not in transform_res.output

    diff_res = runner.invoke(cli, ["diff", str(orig_csv), str(trans_csv)])
    assert diff_res.exit_code == 0
    assert "Transformation Diff Summary" in diff_res.output
    assert "\\n" not in diff_res.output


def test_save_diff_results_csv_detailed_and_summary(tmp_path: Path):
    detailed_csv = tmp_path / "detailed.csv"
    save_diff_results(
        {
            "total_rows": 2,
            "total_columns": 1,
            "changed_cells": 1,
            "change_rate": 0.5,
            "column_changes": {"email": 1},
            "detailed_changes": [
                {
                    "row": 0,
                    "column": "email",
                    "original": "a@example.com",
                    "transform": "*@example.com",
                }
            ],
        },
        detailed_csv,
        "csv",
    )
    with open(detailed_csv, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["row", "column", "original", "transform"]
    assert rows[1] == ["0", "email", "a@example.com", "*@example.com"]

    summary_csv = tmp_path / "summary.csv"
    save_diff_results(
        {
            "total_rows": 2,
            "total_columns": 1,
            "changed_cells": 0,
            "change_rate": 0.0,
            "column_changes": {},
            "detailed_changes": [],
        },
        summary_csv,
        "csv",
    )
    with open(summary_csv, newline="", encoding="utf-8") as f:
        summary_rows = list(csv.reader(f))
    assert summary_rows[0] == ["metric", "value"]
    assert dict(summary_rows[1:])["total_rows"] == "2"


def test_sdk_works_when_pandas_unavailable(monkeypatch):
    monkeypatch.setattr(sdk_client_mod, "pd", None)
    monkeypatch.setattr(sdk_transform_mod, "pd", None)

    client = PallaClient()
    scan_summary = client.quick_scan("Contact alice@example.com")
    assert scan_summary["total_findings"] >= 1

    transformed = client.quick_transform("Contact alice@example.com")
    assert isinstance(transformed, str)
    assert "alice@example.com" not in transformed

    sdk_transform = SDKTransform()
    previews = sdk_transform.preview_transformation("Contact alice@example.com")
    assert len(previews) >= 1
    assert previews[0]["type"] == "email"


def test_sdk_transform_repr_and_report_titles():
    assert repr(SDKTransform()).startswith("SDKTransform(")

    sr = ScanResult(
        findings=[],
        coverage_score=1.0,
        scan_metadata={"source": "unit"},
        policy_hash="hash",
        timestamp=datetime.now(),
        dataset_name="unit",
        total_rows=1,
        total_columns=1,
    )
    ar = AuditReport(
        job_name="hygiene",
        timestamp=datetime.now(),
        policy_hash="hash",
        coverage_score=1.0,
        residual_risk=0.0,
        summary_stats={"total_findings": 0},
        findings_by_type={},
        performance_metrics={"total_time": 0.0},
        samples={},
        scan_result=sr,
    )

    html = HTMLReportGenerator().generate(ar)
    md = MarkdownReportGenerator().generate(ar)
    assert "PII Transformation Audit Report" in html
    assert "PII Transformation Audit Report" in md
    assert "TRANSFORM" not in html
    assert "TRANSFORM" not in md
