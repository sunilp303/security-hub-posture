"""
Escalates root account findings (IAM.4 root MFA, IAM.6 root access key) to SNS.
Root account settings cannot be changed programmatically — human review required.
"""

import json
import os

import boto3

sns = boto3.client("sns")


def remediate(finding: dict) -> str:
    critical_arn = os.environ.get("CRITICAL_SNS_ARN", "")
    if not critical_arn:
        return "Root account finding escalation skipped — CRITICAL_SNS_ARN not configured"

    title = finding.get("Title", "Root account finding")
    account = finding.get("AwsAccountId", "unknown")
    finding_id = finding.get("Id", "unknown")

    message = (
        f"MANUAL ACTION REQUIRED\n\n"
        f"Finding: {title}\n"
        f"Account: {account}\n"
        f"Finding ID: {finding_id}\n\n"
        f"Root account findings cannot be auto-remediated. "
        f"Please review and take action in the AWS console."
    )

    sns.publish(
        TopicArn=critical_arn,
        Subject=f"[ACTION REQUIRED] Root Account Security Finding — {account}",
        Message=message,
    )
    return f"Escalated root account finding to SNS — manual remediation required for finding {finding_id}"
