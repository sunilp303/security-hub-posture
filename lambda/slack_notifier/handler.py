"""
Slack Notifier Lambda
Receives Security Hub findings from EventBridge and posts Block Kit messages
to a Slack channel using an incoming webhook URL stored in SSM.
"""

import json
import os
import urllib.request

import boto3

ssm = boto3.client("ssm")

_webhook_url: str | None = None


def _get_webhook_url() -> str:
    global _webhook_url
    if _webhook_url is None:
        param = ssm.get_parameter(
            Name=os.environ["SLACK_WEBHOOK_SSM_PARAM"],
            WithDecryption=True,
        )
        _webhook_url = param["Parameter"]["Value"]
    return _webhook_url


SEVERITY_COLOR = {
    "CRITICAL": "#cc0000",
    "HIGH": "#ff6600",
    "MEDIUM": "#ffcc00",
    "LOW": "#36a64f",
    "INFORMATIONAL": "#aaaaaa",
}

SEVERITY_EMOJI = {
    "CRITICAL": ":rotating_light:",
    "HIGH": ":warning:",
    "MEDIUM": ":large_yellow_circle:",
    "LOW": ":information_source:",
    "INFORMATIONAL": ":white_circle:",
}


def _build_console_url(region: str, finding_id: str) -> str:
    encoded = urllib.request.quote(finding_id, safe="")
    return (
        f"https://{region}.console.aws.amazon.com/securityhub/home"
        f"?region={region}#/findings?search=Id%3D%255B%2522{encoded}%2522%255D"
    )


def _build_blocks(finding: dict, region: str) -> list:
    severity = finding.get("Severity", {}).get("Label", "UNKNOWN")
    title = finding.get("Title", "Untitled Finding")
    description = finding.get("Description", "")[:300]
    account_id = finding.get("AwsAccountId", "unknown")
    finding_id = finding.get("Id", "")
    resources = finding.get("Resources", [{}])
    resource_id = resources[0].get("Id", "unknown") if resources else "unknown"
    resource_type = resources[0].get("Type", "unknown") if resources else "unknown"
    console_url = _build_console_url(region, finding_id)
    emoji = SEVERITY_EMOJI.get(severity, ":bell:")
    color = SEVERITY_COLOR.get(severity, "#aaaaaa")

    return [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} {severity} Security Hub Finding",
            },
        },
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*{title}*\n{description}"},
            "fields": [
                {"type": "mrkdwn", "text": f"*Account:*\n{account_id}"},
                {"type": "mrkdwn", "text": f"*Region:*\n{region}"},
                {"type": "mrkdwn", "text": f"*Resource Type:*\n{resource_type}"},
                {"type": "mrkdwn", "text": f"*Resource ID:*\n`{resource_id}`"},
            ],
        },
        {
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "View in Security Hub"},
                    "url": console_url,
                    "style": "danger" if severity == "CRITICAL" else "primary",
                }
            ],
        },
        {"type": "divider"},
    ]


def lambda_handler(event: dict, context) -> None:
    webhook_url = _get_webhook_url()
    if webhook_url == "PLACEHOLDER":
        print("Slack webhook URL not configured — skipping notification")
        return

    findings = event.get("detail", {}).get("findings", [])
    region = event.get("region", os.environ.get("AWS_REGION", "us-east-1"))

    for finding in findings:
        severity = finding.get("Severity", {}).get("Label", "UNKNOWN")
        color = SEVERITY_COLOR.get(severity, "#aaaaaa")
        blocks = _build_blocks(finding, region)

        payload = json.dumps(
            {"attachments": [{"color": color, "blocks": blocks}]}
        ).encode()

        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode()
            print(
                json.dumps(
                    {
                        "severity": severity,
                        "title": finding.get("Title"),
                        "slack_status": resp.status,
                        "slack_response": body,
                    }
                )
            )
