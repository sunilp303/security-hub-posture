# AWS Security Hub Posture Management - BETA VERSION

A production-grade Cloud Security Posture Management (CSPM) platform built with Terraform and Python. Aggregates findings from all native AWS security services into Security Hub, routes them with EventBridge, notifies via SNS and Slack, auto-remediates common findings with Lambda, and integrates with external SIEM, SOAR, and XDR platforms.

## Architecture

```
┌─────────────────────────────────────────────┐
│         AWS Security Sources                │
│  GuardDuty · Inspector · Macie              │
│  IAM Access Analyzer · Firewall Manager     │
│  Third-party tools (via API Gateway)        │
└────────────────────┬────────────────────────┘
                     │ ASFF Findings (AWS Security Finding Format)
                     ▼
         ┌───────────────────────┐
         │    AWS Security Hub   │
         │  CIS · FSBP · PCI-DSS │
         └───────────┬───────────┘
                     │ EventBridge events
          ┌──────────┼──────────┐
          ▼          ▼          ▼
     CRITICAL       HIGH      MEDIUM
          │
    ┌─────┴──────────────────────────┐
    │  SNS (email) · Slack · Lambda  │
    └─────┬───────────┬──────────────┘
          │           │
          ▼           ▼
    Remediation   SIEM/SOAR/XDR
    Lambda        Forwarder Lambda
          │           │
          ▼           ▼
    Auto-fix      Splunk / Elastic /
    findings      PagerDuty / ServiceNow /
                  CrowdStrike Falcon
                     +
                  Kinesis Firehose → S3
```

## Inputs / Outputs

| Variable | Required | Description |
|---|---|---|
| `aws_region` | No (default: `us-east-1`) | AWS region |
| `environment` | No (default: `prod`) | dev / staging / prod |
| `owner_email` | **Yes** | Owner tag value |
| `notification_email` | **Yes** | Email for SNS subscriptions |
| `slack_webhook_url` | No | Slack incoming webhook URL |
| `enable_guardduty` | No (default: true) | Enable GuardDuty |
| `enable_inspector` | No (default: true) | Enable Inspector v2 |
| `enable_macie` | No (default: true) | Enable Macie |
| `enable_iam_analyzer` | No (default: true) | Enable IAM Access Analyzer |
| `enable_firewall_manager` | No (default: false) | Enable Firewall Manager (requires Orgs) |
| `siem_type` | No (default: none) | `splunk` / `elastic` / `none` |
| `soar_type` | No (default: none) | `pagerduty` / `servicenow` / `none` |
| `xdr_type` | No (default: none) | `crowdstrike` / `none` |

| Output | Description |
|---|---|
| `third_party_api_url` | POST endpoint for ASFF findings from external tools |
| `third_party_api_key_id` | API Gateway key ID (retrieve value with AWS CLI) |
| `siem_archive_bucket` | S3 bucket with gzip-compressed finding archives |
| `cloudwatch_dashboard_url` | Direct link to the SecurityHub-Overview dashboard |

## Project Structure

```
security-hub-posture/
├── terraform/
│   ├── main.tf                     # Provider, backend, locals
│   ├── variables.tf                # All input variables
│   ├── outputs.tf                  # Key ARNs and URLs
│   ├── security_hub.tf             # Hub enablement + standards + products
│   ├── guardduty.tf
│   ├── inspector.tf
│   ├── macie.tf
│   ├── iam_analyzer.tf
│   ├── firewall_manager.tf
│   ├── sns.tf                      # 3 SNS topics (CRITICAL/HIGH/MEDIUM)
│   ├── eventbridge.tf              # 4 EventBridge rules + targets
│   ├── lambda.tf                   # All 4 Lambda functions + IAM roles
│   ├── third_party_integration.tf  # API Gateway ingestion endpoint
│   ├── siem_soar_xdr.tf            # Firehose + S3 archive
│   └── cloudwatch.tf               # Dashboards, alarms, log groups
└── lambda/
    ├── slack_notifier/handler.py   # Slack Block Kit notifications
    ├── remediation/
    │   ├── handler.py              # Finding dispatcher
    │   └── remediators/            # S3, SG, EBS, IMDSv2, IAM root
    ├── third_party_forwarder/      # ASFF ingestion from external tools
    └── siem_forwarder/             # Splunk / Elastic / PagerDuty / CrowdStrike
```

## Quick Start

```bash
cd terraform
terraform init
cp terraform.tfvars.example terraform.tfvars  # edit with your values
terraform plan -out=tfplan
terraform apply tfplan
```

## Auto-Remediation Coverage

| Finding | Control | Action |
|---|---|---|
| S3 bucket public access | S3.1, S3.2 | Enable Block Public Access |
| Unrestricted SSH/RDP | EC2.18, EC2.19 | Revoke 0.0.0.0/0 ingress |
| EBS not encrypted by default | EC2.7 | Enable EBS default encryption |
| EC2 IMDSv1 enabled | EC2.10 | Enforce IMDSv2 |
| Root account no MFA / has access key | IAM.4, IAM.6 | Escalate to SNS (manual) |

## Third-Party Integration

Any tool that produces ASFF-formatted findings can POST to the API Gateway endpoint:

```bash
curl -X POST https://<api-id>.execute-api.<region>.amazonaws.com/v1/findings \
  -H "x-api-key: <key>" \
  -H "Content-Type: application/json" \
  -d '[{ ...ASFF finding... }]'
```

Tested integrations: CrowdStrike Falcon, Palo Alto Prisma Cloud, Rapid7 InsightVM, Tenable.io, Qualys VMDR.

## SIEM / SOAR / XDR Options

| Platform | Type | Config |
|---|---|---|
| Splunk | SIEM | `siem_type = "splunk"` + HEC URL + token |
| Elastic | SIEM | `siem_type = "elastic"` + endpoint + API key |
| PagerDuty | SOAR | `soar_type = "pagerduty"` + Events API key |
| ServiceNow | SOAR | `soar_type = "servicenow"` + REST endpoint |
| CrowdStrike Falcon | XDR | `xdr_type = "crowdstrike"` + client ID + secret |
| All platforms | SIEM (raw) | S3 archive via Kinesis Firehose (always on) |
