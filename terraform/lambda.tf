# --- SSM Parameters (store sensitive config, not plaintext env vars) ---

resource "aws_ssm_parameter" "slack_webhook_url" {
  name  = "${local.ssm_prefix}/slack-webhook-url"
  type  = "SecureString"
  value = var.slack_webhook_url != "" ? var.slack_webhook_url : "PLACEHOLDER"
}

resource "aws_ssm_parameter" "soar_webhook_url" {
  name  = "${local.ssm_prefix}/soar-webhook-url"
  type  = "SecureString"
  value = var.soar_webhook_url != "" ? var.soar_webhook_url : "PLACEHOLDER"
}

resource "aws_ssm_parameter" "splunk_hec_token" {
  name  = "${local.ssm_prefix}/splunk-hec-token"
  type  = "SecureString"
  value = var.splunk_hec_token != "" ? var.splunk_hec_token : "PLACEHOLDER"
}

resource "aws_ssm_parameter" "elastic_api_key" {
  name  = "${local.ssm_prefix}/elastic-api-key"
  type  = "SecureString"
  value = var.elastic_api_key != "" ? var.elastic_api_key : "PLACEHOLDER"
}

resource "aws_ssm_parameter" "crowdstrike_client_secret" {
  name  = "${local.ssm_prefix}/crowdstrike-client-secret"
  type  = "SecureString"
  value = var.crowdstrike_client_secret != "" ? var.crowdstrike_client_secret : "PLACEHOLDER"
}

# --- Lambda packaging ---

data "archive_file" "slack_notifier" {
  type        = "zip"
  source_dir  = "${path.root}/../lambda/slack_notifier"
  output_path = "${path.root}/../lambda/slack_notifier.zip"
}

data "archive_file" "remediation" {
  type        = "zip"
  source_dir  = "${path.root}/../lambda/remediation"
  output_path = "${path.root}/../lambda/remediation.zip"
}

data "archive_file" "third_party_forwarder" {
  type        = "zip"
  source_dir  = "${path.root}/../lambda/third_party_forwarder"
  output_path = "${path.root}/../lambda/third_party_forwarder.zip"
}

data "archive_file" "siem_forwarder" {
  type        = "zip"
  source_dir  = "${path.root}/../lambda/siem_forwarder"
  output_path = "${path.root}/../lambda/siem_forwarder.zip"
}

# =============================================================================
# Slack Notifier Lambda
# =============================================================================

resource "aws_iam_role" "slack_notifier" {
  name = "${var.environment}-slack-notifier-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "slack_notifier" {
  name = "slack-notifier-policy"
  role = aws_iam_role.slack_notifier.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${var.environment}-slack-notifier:*"
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = aws_ssm_parameter.slack_webhook_url.arn
      }
    ]
  })
}

resource "aws_lambda_function" "slack_notifier" {
  function_name    = "${var.environment}-slack-notifier"
  role             = aws_iam_role.slack_notifier.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.slack_notifier.output_path
  source_code_hash = data.archive_file.slack_notifier.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      SLACK_WEBHOOK_SSM_PARAM = aws_ssm_parameter.slack_webhook_url.name
      ENVIRONMENT             = var.environment
    }
  }
}

# =============================================================================
# Remediation Lambda
# =============================================================================

resource "aws_iam_role" "remediation" {
  name = "${var.environment}-remediation-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "remediation" {
  name = "remediation-policy"
  role = aws_iam_role.remediation.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${var.environment}-remediation:*"
      },
      # Security Hub: mark findings resolved
      {
        Effect   = "Allow"
        Action   = ["securityhub:UpdateFindings", "securityhub:BatchUpdateFindings"]
        Resource = "*"
      },
      # S3: block public access
      {
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock"]
        Resource = "*"
      },
      # EC2: revoke SG ingress, enable EBS encryption, set IMDSv2
      {
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress",
          "ec2:DescribeSecurityGroups",
          "ec2:EnableEbsEncryptionByDefault",
          "ec2:GetEbsEncryptionByDefault",
          "ec2:ModifyInstanceMetadataOptions",
          "ec2:DescribeInstances"
        ]
        Resource = "*"
      },
      # SNS: escalate unfixable findings (e.g. root MFA)
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = var.severity_filter_critical ? aws_sns_topic.critical[0].arn : "*"
      }
    ]
  })
}

resource "aws_lambda_function" "remediation" {
  function_name    = "${var.environment}-remediation"
  role             = aws_iam_role.remediation.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.remediation.output_path
  source_code_hash = data.archive_file.remediation.output_base64sha256
  timeout          = 120

  environment {
    variables = {
      ENVIRONMENT      = var.environment
      CRITICAL_SNS_ARN = var.severity_filter_critical ? aws_sns_topic.critical[0].arn : ""
    }
  }
}

# =============================================================================
# SIEM Forwarder Lambda
# =============================================================================

resource "aws_iam_role" "siem_forwarder" {
  name = "${var.environment}-siem-forwarder-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "siem_forwarder" {
  name = "siem-forwarder-policy"
  role = aws_iam_role.siem_forwarder.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${var.environment}-siem-forwarder:*"
      },
      {
        Effect   = "Allow"
        Action   = ["firehose:PutRecord", "firehose:PutRecordBatch"]
        Resource = aws_kinesis_firehose_delivery_stream.siem.arn
      },
      {
        Effect = "Allow"
        Action = ["ssm:GetParameter"]
        Resource = [
          aws_ssm_parameter.soar_webhook_url.arn,
          aws_ssm_parameter.splunk_hec_token.arn,
          aws_ssm_parameter.elastic_api_key.arn,
          aws_ssm_parameter.crowdstrike_client_secret.arn,
        ]
      }
    ]
  })
}

resource "aws_lambda_function" "siem_forwarder" {
  function_name    = "${var.environment}-siem-forwarder"
  role             = aws_iam_role.siem_forwarder.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.siem_forwarder.output_path
  source_code_hash = data.archive_file.siem_forwarder.output_base64sha256
  timeout          = 60

  environment {
    variables = {
      ENVIRONMENT                  = var.environment
      SIEM_TYPE                    = var.siem_type
      SPLUNK_HEC_URL               = var.splunk_hec_url
      SPLUNK_HEC_TOKEN_SSM_PARAM   = aws_ssm_parameter.splunk_hec_token.name
      ELASTIC_ENDPOINT             = var.elastic_endpoint
      ELASTIC_API_KEY_SSM_PARAM    = aws_ssm_parameter.elastic_api_key.name
      SOAR_TYPE                    = var.soar_type
      SOAR_WEBHOOK_SSM_PARAM       = aws_ssm_parameter.soar_webhook_url.name
      XDR_TYPE                     = var.xdr_type
      CROWDSTRIKE_API_URL          = var.crowdstrike_api_url
      CROWDSTRIKE_CLIENT_ID        = var.crowdstrike_client_id
      CROWDSTRIKE_SECRET_SSM_PARAM = aws_ssm_parameter.crowdstrike_client_secret.name
    }
  }
}

# =============================================================================
# Third-Party Forwarder Lambda
# =============================================================================

resource "aws_iam_role" "third_party_forwarder" {
  name = "${var.environment}-third-party-forwarder-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "third_party_forwarder" {
  name = "third-party-forwarder-policy"
  role = aws_iam_role.third_party_forwarder.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${local.region}:${local.account_id}:log-group:/aws/lambda/${var.environment}-third-party-forwarder:*"
      },
      {
        Effect   = "Allow"
        Action   = ["securityhub:BatchImportFindings"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_lambda_function" "third_party_forwarder" {
  function_name    = "${var.environment}-third-party-forwarder"
  role             = aws_iam_role.third_party_forwarder.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.third_party_forwarder.output_path
  source_code_hash = data.archive_file.third_party_forwarder.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      ENVIRONMENT = var.environment
    }
  }
}

resource "aws_lambda_permission" "apigw_third_party_forwarder" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.third_party_forwarder.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.third_party.execution_arn}/*/*"
}
