"""
Remediation Lambda
Dispatches auto-remediation actions based on Security Hub finding types.
After remediation, marks the finding Workflow.Status = RESOLVED in Security Hub.
"""

import json
import os

import boto3

from remediators import ebs_encryption, ec2_imdsv2, iam_root_alert, s3_public_block, sg_open_ports

securityhub = boto3.client("securityhub")

# Maps a substring of the finding GeneratorId / Title to a remediator module.
# Order matters — more specific patterns first.
REMEDIATOR_MAP = [
    ("S3.2", s3_public_block),
    ("S3.1", s3_public_block),
    ("EC2.19", sg_open_ports),
    ("EC2.18", sg_open_ports),
    ("EC2.7", ebs_encryption),
    ("EC2.10", ec2_imdsv2),
    ("IAM.4", iam_root_alert),
    ("IAM.6", iam_root_alert),
]


def _resolve_finding(finding_id: str, product_arn: str, note: str) -> None:
    securityhub.batch_update_findings(
        FindingIdentifiers=[{"Id": finding_id, "ProductArn": product_arn}],
        Workflow={"Status": "RESOLVED"},
        Note={"Text": note[:512], "UpdatedBy": "auto-remediation-lambda"},
    )


def lambda_handler(event: dict, context) -> dict:
    findings = event.get("detail", {}).get("findings", [])
    results = []

    for finding in findings:
        finding_id = finding.get("Id", "")
        product_arn = finding.get("ProductArn", "")
        generator_id = finding.get("GeneratorId", "")
        title = finding.get("Title", "")

        matched = False
        for pattern, remediator in REMEDIATOR_MAP:
            if pattern in generator_id or pattern in title:
                matched = True
                try:
                    note = remediator.remediate(finding)
                    _resolve_finding(finding_id, product_arn, note)
                    print(json.dumps({"status": "remediated", "finding_id": finding_id, "pattern": pattern, "note": note}))
                    results.append({"finding_id": finding_id, "status": "remediated", "pattern": pattern})
                except Exception as exc:
                    print(json.dumps({"status": "error", "finding_id": finding_id, "pattern": pattern, "error": str(exc)}))
                    results.append({"finding_id": finding_id, "status": "error", "error": str(exc)})
                break

        if not matched:
            print(json.dumps({"status": "no_remediator", "finding_id": finding_id, "generator_id": generator_id}))
            results.append({"finding_id": finding_id, "status": "no_remediator"})

    return {"remediated": len([r for r in results if r["status"] == "remediated"]), "details": results}
