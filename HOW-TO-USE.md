# How to Use — AWS Security Hub Posture Management

## Prerequisites

| Requirement | Notes |
|---|---|
| AWS account | Admin-level IAM permissions required |
| Terraform >= 1.6 | `terraform -version` |
| AWS CLI v2 | Configured with `aws configure` |
| Python 3.12 | For local Lambda testing only |
| Slack webhook | Optional — create an Incoming Webhook app in your workspace |
| AWS Organizations | Required only if `enable_firewall_manager = true` |

---

## Step 1 — Clone and Configure

```bash
git clone <repo-url>
cd security-hub-posture
```

Create `terraform/terraform.tfvars`:

```hcl
aws_region         = "us-east-1"
environment        = "prod"
owner_email        = "you@example.com"
notification_email = "security-team@example.com"
slack_webhook_url  = "https://hooks.slack.com/services/T.../B.../..."

# Enable/disable services
enable_guardduty        = true
enable_inspector        = true
enable_macie            = true
enable_iam_analyzer     = true
enable_firewall_manager = false   # set true only if you have AWS Organizations

# SIEM (choose one or "none")
siem_type       = "splunk"
splunk_hec_url  = "https://splunk.example.com:8088/services/collector"
splunk_hec_token = "abc123..."

# SOAR (choose one or "none")
soar_type        = "pagerduty"
soar_webhook_url = "your-pagerduty-routing-key"

# XDR (choose one or "none")
xdr_type                  = "none"
crowdstrike_client_id     = ""
crowdstrike_client_secret = ""
```

---

## Step 2 — Deploy

```bash
cd terraform
terraform init
terraform plan -out=tfplan
terraform apply tfplan
```

**After apply**, note the outputs:

```
third_party_api_url      = "https://abc123.execute-api.us-east-1.amazonaws.com/v1/findings"
third_party_api_key_id   = "abc123xyz"
siem_archive_bucket      = "prod-securityhub-findings-archive-123456789012"
cloudwatch_dashboard_url = "https://us-east-1.console.aws.amazon.com/cloudwatch/..."
```

Confirm your notification email subscription — AWS sends a confirmation email to `notification_email`.

---

## Step 3 — Retrieve the API Key Value

The API key value is not shown in Terraform outputs (it's sensitive). Retrieve it with:

```bash
KEY_ID=$(terraform output -raw third_party_api_key_id)
aws apigateway get-api-key --api-key $KEY_ID --include-value --query 'value' --output text
```

Store this key in your third-party tools as the `x-api-key` header value.

---

## Step 4 — Test the Setup

### Test GuardDuty → Security Hub
```bash
DETECTOR=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)
aws guardduty create-sample-findings --detector-id $DETECTOR --finding-types "Recon:EC2/PortProbeUnprotectedPort"
```
Wait ~2 minutes, then check Security Hub → Findings in the AWS console.

### Test EventBridge → Slack / SNS
In the AWS console: EventBridge → Event buses → default → Send events.

Use this test payload:
```json
{
  "source": "aws.securityhub",
  "detail-type": "Security Hub Findings - Imported",
  "detail": {
    "findings": [{
      "Id": "test-finding-001",
      "Title": "Test CRITICAL Finding",
      "Description": "This is a manual test event",
      "Severity": { "Label": "CRITICAL" },
      "RecordState": "ACTIVE",
      "Workflow": { "Status": "NEW" },
      "AwsAccountId": "123456789012",
      "ProductArn": "arn:aws:securityhub:us-east-1::product/aws/guardduty",
      "GeneratorId": "test",
      "Types": ["Software and Configuration Checks"],
      "Resources": [{ "Type": "AwsEc2Instance", "Id": "arn:aws:ec2:us-east-1:123456789012:instance/i-test" }],
      "CreatedAt": "2026-01-01T00:00:00Z",
      "UpdatedAt": "2026-01-01T00:00:00Z",
      "SchemaVersion": "2018-10-08"
    }]
  }
}
```

Verify: Slack message received, SNS email delivered, Lambda logs in CloudWatch.

### Test Third-Party Ingestion
```bash
API_URL=$(terraform output -raw third_party_api_url)
API_KEY="<key from Step 3>"

curl -X POST "$API_URL" \
  -H "x-api-key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '[{
    "SchemaVersion": "2018-10-08",
    "Id": "third-party/test-001",
    "ProductArn": "arn:aws:securityhub:us-east-1:123456789012:product/123456789012/default",
    "GeneratorId": "my-scanner",
    "AwsAccountId": "123456789012",
    "Types": ["Software and Configuration Checks"],
    "CreatedAt": "2026-01-01T00:00:00Z",
    "UpdatedAt": "2026-01-01T00:00:00Z",
    "Severity": { "Label": "HIGH", "Normalized": 70 },
    "Title": "Test finding from third-party tool",
    "Description": "Injected via the posture management ingestion API",
    "Resources": [{ "Type": "AwsS3Bucket", "Id": "arn:aws:s3:::my-test-bucket" }]
  }]'
```

Expected response: `{"imported": 1, "failed": 0}`

### Test Auto-Remediation
```bash
# Create a public S3 bucket (this triggers Macie/Security Hub S3.2)
aws s3api create-bucket --bucket test-public-remediation-$(date +%s) --region us-east-1
aws s3api put-bucket-acl --bucket <bucket-name> --acl public-read
```
Wait for Security Hub to detect the finding (~15 min with Macie). The remediation Lambda will block public access and mark the finding RESOLVED.

---

## Step 5 — View the Dashboard

Navigate to the CloudWatch dashboard URL from `terraform output cloudwatch_dashboard_url`.

Widgets show:
- CRITICAL and HIGH finding counts over time
- Remediation Lambda invocations vs errors
- Firehose delivery freshness
- Slack notifier health

---

## Configuring Integrations

### Splunk (via Firehose → S3)
1. Install the [Splunk Add-on for AWS](https://splunkbase.splunk.com/app/1876) on your Splunk instance
2. Configure an S3 input pointing at `siem_archive_bucket`
3. Set sourcetype to `aws:securityhub`

### Splunk (via HEC direct)
Set `siem_type = "splunk"`, `splunk_hec_url`, and `splunk_hec_token` in tfvars, then `terraform apply`.

### Elastic
Set `siem_type = "elastic"`, `elastic_endpoint`, and `elastic_api_key`. The siem_forwarder Lambda indexes findings directly into an `securityhub-findings` index.

### PagerDuty
1. Create a new Service in PagerDuty with "Events API v2" integration
2. Copy the Integration Key (routing key)
3. Set `soar_type = "pagerduty"`, `soar_webhook_url = "<routing key>"`

### ServiceNow
1. Enable the REST API in ServiceNow
2. Create a scripted REST API endpoint that accepts incident payloads
3. Set `soar_type = "servicenow"`, `soar_webhook_url = "<endpoint URL>"`

### CrowdStrike Falcon
1. Create a CrowdStrike API client with `indicators:write` scope
2. Set `xdr_type = "crowdstrike"`, `crowdstrike_client_id`, `crowdstrike_client_secret`

### Palo Alto Prisma Cloud / Rapid7 / Tenable / Qualys
Configure the tool to export findings in ASFF format to:
`POST <third_party_api_url>` with header `x-api-key: <key>`

---

## Troubleshooting

| Symptom | Check |
|---|---|
| No Slack messages | CloudWatch Logs → `/aws/lambda/prod-slack-notifier` — check for SSM param errors |
| Findings not appearing in Security Hub | Verify service is enabled; check product subscription in `security_hub.tf` |
| Remediation not triggering | Check EventBridge rule is enabled; Lambda logs in `/aws/lambda/prod-remediation` |
| Third-party API returns 403 | Confirm `x-api-key` header matches the retrieved API key value |
| Firehose files not appearing in S3 | Firehose buffers for 60s — wait; check `/aws/firehose/prod-securityhub` log group |
| `enable_firewall_manager = true` fails | FMS requires AWS Organizations and a delegated admin account set up first |

---

## Destroying the Stack

```bash
cd terraform
terraform destroy
```

Note: S3 buckets with objects will block destroy. Empty the archive bucket first:
```bash
aws s3 rm s3://$(terraform output -raw siem_archive_bucket) --recursive
```
