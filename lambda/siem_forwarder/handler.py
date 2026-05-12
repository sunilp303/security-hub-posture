"""
SIEM / SOAR / XDR Forwarder Lambda
Routes Security Hub findings to external platforms based on environment config:
  - SIEM: Splunk HEC or Elastic
  - SOAR: PagerDuty or ServiceNow
  - XDR: CrowdStrike Falcon
All credentials are read from SSM SecureString parameters at cold start.
"""

import json
import os
import time
import urllib.request
import urllib.error

import boto3

ssm = boto3.client("ssm")

_secrets: dict = {}


def _get_secret(param_name: str) -> str:
    if param_name not in _secrets:
        param = ssm.get_parameter(Name=param_name, WithDecryption=True)
        _secrets[param_name] = param["Parameter"]["Value"]
    return _secrets[param_name]


def _post_json(url: str, payload: dict, headers: dict, timeout: int = 15) -> int:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status


# ---------------------------------------------------------------------------
# SIEM
# ---------------------------------------------------------------------------

def _forward_splunk(finding: dict) -> None:
    hec_url = os.environ["SPLUNK_HEC_URL"]
    token = _get_secret(os.environ["SPLUNK_HEC_TOKEN_SSM_PARAM"])
    if hec_url == "" or token == "PLACEHOLDER":
        print("Splunk HEC not configured — skipping")
        return
    payload = {"event": finding, "sourcetype": "aws:securityhub"}
    status = _post_json(hec_url, payload, {"Authorization": f"Splunk {token}"})
    print(json.dumps({"siem": "splunk", "status": status}))


def _forward_elastic(finding: dict) -> None:
    endpoint = os.environ.get("ELASTIC_ENDPOINT", "")
    api_key = _get_secret(os.environ["ELASTIC_API_KEY_SSM_PARAM"])
    if not endpoint or api_key == "PLACEHOLDER":
        print("Elastic not configured — skipping")
        return
    index_url = f"{endpoint}/securityhub-findings/_doc"
    status = _post_json(index_url, finding, {"Authorization": f"ApiKey {api_key}"})
    print(json.dumps({"siem": "elastic", "status": status}))


# ---------------------------------------------------------------------------
# SOAR
# ---------------------------------------------------------------------------

def _forward_pagerduty(finding: dict) -> None:
    # For PagerDuty, soar_webhook_url stores the 32-char Events API v2 integration key
    # (also called the routing key), NOT a URL. The endpoint URL is hardcoded below.
    integration_key = _get_secret(os.environ["SOAR_WEBHOOK_SSM_PARAM"])
    if integration_key == "PLACEHOLDER":
        print("PagerDuty not configured — skipping")
        return
    severity = finding.get("Severity", {}).get("Label", "UNKNOWN").lower()
    pd_severity_map = {"critical": "critical", "high": "error", "medium": "warning", "low": "info"}
    payload = {
        "routing_key": integration_key,
        "event_action": "trigger",
        "payload": {
            "summary": finding.get("Title", "Security Hub Finding"),
            "source": finding.get("AwsAccountId", "aws"),
            "severity": pd_severity_map.get(severity, "warning"),
            "custom_details": finding,
        },
        "dedup_key": finding.get("Id", ""),
    }
    status = _post_json("https://events.pagerduty.com/v2/enqueue", payload, {})
    print(json.dumps({"soar": "pagerduty", "status": status}))


def _forward_servicenow(finding: dict) -> None:
    webhook_url = _get_secret(os.environ["SOAR_WEBHOOK_SSM_PARAM"])
    if webhook_url == "PLACEHOLDER":
        print("ServiceNow not configured — skipping")
        return
    payload = {
        "short_description": finding.get("Title", "Security Hub Finding"),
        "description": json.dumps(finding, indent=2),
        "urgency": "1" if finding.get("Severity", {}).get("Label") == "CRITICAL" else "2",
        "impact": "1",
        "category": "Security",
    }
    status = _post_json(webhook_url, payload, {})
    print(json.dumps({"soar": "servicenow", "status": status}))


# ---------------------------------------------------------------------------
# XDR
# ---------------------------------------------------------------------------

_crowdstrike_token: str | None = None
_crowdstrike_token_expiry: float = 0.0


def _get_crowdstrike_token() -> str:
    global _crowdstrike_token, _crowdstrike_token_expiry
    # Refresh 60 seconds before expiry to handle warm Lambda instances (tokens last 30 min)
    if _crowdstrike_token and time.time() < _crowdstrike_token_expiry:
        return _crowdstrike_token
    client_id = os.environ["CROWDSTRIKE_CLIENT_ID"]
    client_secret = _get_secret(os.environ["CROWDSTRIKE_SECRET_SSM_PARAM"])
    api_url = os.environ["CROWDSTRIKE_API_URL"]

    payload = f"client_id={client_id}&client_secret={client_secret}".encode()
    req = urllib.request.Request(
        f"{api_url}/oauth2/token",
        data=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read())
        _crowdstrike_token = data["access_token"]
        _crowdstrike_token_expiry = time.time() + data.get("expires_in", 1800) - 60
    return _crowdstrike_token


def _forward_crowdstrike(finding: dict) -> None:
    if os.environ.get("CROWDSTRIKE_CLIENT_ID", "") == "":
        print("CrowdStrike not configured — skipping")
        return
    api_url = os.environ["CROWDSTRIKE_API_URL"]
    token = _get_crowdstrike_token()
    # Forward findings to CrowdStrike Falcon LogScale (Next-Gen SIEM) via structured ingestion.
    # Security Hub findings are misconfig/vuln events, not threat-intel IOCs — the correct
    # XDR data path is log ingest, not the Falcon X Recon indicators API.
    payload = [
        {
            "tags": {"#type": "SecurityHub", "environment": os.environ.get("ENVIRONMENT", "")},
            "events": [
                {
                    "timestamp": finding.get("UpdatedAt", ""),
                    "attributes": {
                        "id": finding.get("Id", ""),
                        "title": finding.get("Title", ""),
                        "severity": finding.get("Severity", {}).get("Label", "UNKNOWN"),
                        "account": finding.get("AwsAccountId", ""),
                        "generator_id": finding.get("GeneratorId", ""),
                        "resource_type": finding.get("Resources", [{}])[0].get("Type", ""),
                        "resource_id": finding.get("Resources", [{}])[0].get("Id", ""),
                    },
                }
            ],
        }
    ]
    status = _post_json(
        f"{api_url}/loggingapi/combined/ngsiem-ingest/v1",
        payload,
        {"Authorization": f"Bearer {token}"},
    )
    print(json.dumps({"xdr": "crowdstrike", "status": status}))


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------

def lambda_handler(event: dict, context) -> None:
    findings = event.get("detail", {}).get("findings", [])
    siem_type = os.environ.get("SIEM_TYPE", "none")
    soar_type = os.environ.get("SOAR_TYPE", "none")
    xdr_type = os.environ.get("XDR_TYPE", "none")

    for finding in findings:
        # SIEM
        if siem_type == "splunk":
            try:
                _forward_splunk(finding)
            except Exception as e:
                print(json.dumps({"error": "splunk", "detail": str(e)}))

        elif siem_type == "elastic":
            try:
                _forward_elastic(finding)
            except Exception as e:
                print(json.dumps({"error": "elastic", "detail": str(e)}))

        # SOAR
        if soar_type == "pagerduty":
            try:
                _forward_pagerduty(finding)
            except Exception as e:
                print(json.dumps({"error": "pagerduty", "detail": str(e)}))

        elif soar_type == "servicenow":
            try:
                _forward_servicenow(finding)
            except Exception as e:
                print(json.dumps({"error": "servicenow", "detail": str(e)}))

        # XDR
        if xdr_type == "crowdstrike":
            try:
                _forward_crowdstrike(finding)
            except Exception as e:
                print(json.dumps({"error": "crowdstrike", "detail": str(e)}))
