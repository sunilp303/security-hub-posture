# --- S3 bucket: raw finding archive for SIEM ingestion ---

resource "aws_s3_bucket" "siem_archive" {
  bucket = "${var.environment}-securityhub-findings-archive-${local.account_id}"
}

resource "aws_s3_bucket_versioning" "siem_archive" {
  bucket = aws_s3_bucket.siem_archive.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "siem_archive" {
  bucket = aws_s3_bucket.siem_archive.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "siem_archive" {
  bucket                  = aws_s3_bucket.siem_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "siem_archive" {
  bucket = aws_s3_bucket.siem_archive.id
  rule {
    id     = "expire-old-findings"
    status = "Enabled"
    filter { prefix = "" }
    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    expiration {
      days = 365
    }
  }
}

# --- IAM: Firehose service role ---

resource "aws_iam_role" "firehose" {
  name = "${var.environment}-firehose-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "firehose.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "firehose" {
  name = "firehose-s3-policy"
  role = aws_iam_role.firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:AbortMultipartUpload",
          "s3:GetBucketLocation",
          "s3:GetObject",
          "s3:ListBucket",
          "s3:ListBucketMultipartUploads",
          "s3:PutObject"
        ]
        Resource = [
          aws_s3_bucket.siem_archive.arn,
          "${aws_s3_bucket.siem_archive.arn}/*"
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:PutLogEvents"]
        Resource = "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/firehose/*"
      }
    ]
  })
}

# --- Kinesis Data Firehose: delivers all findings to S3 ---
# Splunk: enable direct HEC delivery by changing destination to "splunk"
# and setting splunk_configuration instead of extended_s3_configuration.
# Elastic: use the Elastic Agent S3 input to read from this bucket,
# or wire the siem_forwarder Lambda to POST directly to your Elastic cluster.

resource "aws_kinesis_firehose_delivery_stream" "siem" {
  name        = "${var.environment}-securityhub-findings-stream"
  destination = "extended_s3"

  extended_s3_configuration {
    role_arn            = aws_iam_role.firehose.arn
    bucket_arn          = aws_s3_bucket.siem_archive.arn
    buffering_size      = 5
    buffering_interval  = 60
    compression_format  = "GZIP"
    prefix              = "year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/hour=!{timestamp:HH}/"
    error_output_prefix = "errors/!{firehose:error-output-type}/year=!{timestamp:yyyy}/month=!{timestamp:MM}/day=!{timestamp:dd}/"

    cloudwatch_logging_options {
      enabled         = true
      log_group_name  = "/aws/firehose/${var.environment}-securityhub"
      log_stream_name = "S3Delivery"
    }
  }
}

resource "aws_cloudwatch_log_group" "firehose" {
  name              = "/aws/firehose/${var.environment}-securityhub"
  retention_in_days = 14
}

# =============================================================================
# SIEM Integration Notes (documented here for operators)
# =============================================================================
#
# SPLUNK:
#   Option A (recommended): Change firehose destination to "splunk" and set:
#     splunk_configuration { hec_endpoint = var.splunk_hec_url, hec_token = var.splunk_hec_token }
#   Option B: Install "Splunk Add-on for AWS" and point it at the S3 archive bucket.
#   Option C: Set siem_type = "splunk" — the siem_forwarder Lambda will POST to HEC directly.
#
# ELASTIC:
#   Option A: Use Elastic Agent with the S3 input module pointing at the archive bucket.
#   Option B: Set siem_type = "elastic" — siem_forwarder Lambda POSTs to your cluster.
#
# SOAR — PagerDuty:
#   Set soar_type = "pagerduty" and soar_webhook_url = <PagerDuty Events API v2 URL>.
#   CRITICAL findings trigger a PagerDuty incident via the siem_forwarder Lambda.
#
# SOAR — ServiceNow:
#   Set soar_type = "servicenow" and soar_webhook_url = <ServiceNow REST endpoint>.
#
# XDR — CrowdStrike Falcon:
#   Set xdr_type = "crowdstrike", crowdstrike_api_url, crowdstrike_client_id,
#   and crowdstrike_client_secret. The siem_forwarder Lambda obtains an OAuth2 token
#   and POST indicators to the CrowdStrike Falcon X Recon API.
#
# XDR — Palo Alto Cortex XSOAR:
#   Use the third-party ingestion API Gateway endpoint — Cortex XSOAR has a native
#   AWS Security Hub integration that can POST findings in ASFF format.
