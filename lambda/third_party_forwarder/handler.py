"""
Third-Party ASFF Forwarder Lambda
Receives ASFF-formatted findings via API Gateway and imports them into Security Hub.
Supports any tool that can POST AWS Security Finding Format (ASFF) JSON payloads:
CrowdStrike Falcon, Palo Alto Prisma Cloud, Rapid7 InsightVM, Tenable.io, Qualys VMDR, custom scripts.
"""

import json

import boto3

securityhub = boto3.client("securityhub")

REQUIRED_ASFF_FIELDS = {
    "SchemaVersion",
    "Id",
    "ProductArn",
    "GeneratorId",
    "AwsAccountId",
    "Types",
    "CreatedAt",
    "UpdatedAt",
    "Severity",
    "Resources",
    "Title",
}


def _response(status_code: int, body: dict) -> dict:
    return {
        "statusCode": status_code,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps(body),
    }


def _validate_finding(finding: dict) -> list[str]:
    missing = [f for f in REQUIRED_ASFF_FIELDS if f not in finding]
    return missing


def lambda_handler(event: dict, context) -> dict:
    try:
        body = json.loads(event.get("body") or "{}")
    except json.JSONDecodeError:
        return _response(400, {"error": "Invalid JSON body"})

    findings = body if isinstance(body, list) else body.get("Findings", [body])

    if not findings:
        return _response(400, {"error": "No findings provided. Send a list or {\"Findings\": [...]} object."})

    if len(findings) > 100:
        return _response(400, {"error": "Maximum 100 findings per request (AWS BatchImportFindings limit)"})

    # Validate ASFF structure
    validation_errors = []
    for i, finding in enumerate(findings):
        missing = _validate_finding(finding)
        if missing:
            validation_errors.append({"index": i, "missing_fields": missing})

    if validation_errors:
        return _response(400, {"error": "ASFF validation failed", "details": validation_errors})

    response = securityhub.batch_import_findings(Findings=findings)

    failed_count = response.get("FailedCount", 0)
    success_count = response.get("SuccessCount", 0)
    failed_findings = response.get("FailedFindings", [])

    print(
        json.dumps({
            "imported": success_count,
            "failed": failed_count,
            "failed_details": failed_findings,
        })
    )

    if failed_count > 0:
        return _response(207, {
            "imported": success_count,
            "failed": failed_count,
            "failed_findings": failed_findings,
        })

    return _response(200, {"imported": success_count, "failed": 0})
