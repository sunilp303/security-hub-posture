# EventBridge rules route Security Hub findings by severity to appropriate targets.
# Each rule filters on RecordState=ACTIVE and Workflow.Status=NEW to avoid
# re-processing suppressed or already-handled findings.

# --- CRITICAL: SNS + Slack + Remediation + SIEM ---

resource "aws_cloudwatch_event_rule" "critical" {
  count       = var.severity_filter_critical ? 1 : 0
  name        = "${var.environment}-securityhub-critical-findings"
  description = "Routes CRITICAL Security Hub findings to SNS, Slack, remediation, and SIEM"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["CRITICAL"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "critical_sns" {
  count     = var.severity_filter_critical ? 1 : 0
  rule      = aws_cloudwatch_event_rule.critical[0].name
  target_id = "CriticalSNS"
  arn       = aws_sns_topic.critical[0].arn
}

resource "aws_cloudwatch_event_target" "critical_slack" {
  count     = var.severity_filter_critical ? 1 : 0
  rule      = aws_cloudwatch_event_rule.critical[0].name
  target_id = "CriticalSlack"
  arn       = aws_lambda_function.slack_notifier.arn
}

resource "aws_cloudwatch_event_target" "critical_remediation" {
  count     = var.severity_filter_critical ? 1 : 0
  rule      = aws_cloudwatch_event_rule.critical[0].name
  target_id = "CriticalRemediation"
  arn       = aws_lambda_function.remediation.arn
}

resource "aws_cloudwatch_event_target" "critical_siem" {
  count     = var.severity_filter_critical ? 1 : 0
  rule      = aws_cloudwatch_event_rule.critical[0].name
  target_id = "CriticalSIEM"
  arn       = aws_lambda_function.siem_forwarder.arn
}

# --- HIGH: SNS + Slack + SIEM ---

resource "aws_cloudwatch_event_rule" "high" {
  count       = var.severity_filter_high ? 1 : 0
  name        = "${var.environment}-securityhub-high-findings"
  description = "Routes HIGH Security Hub findings to SNS, Slack, and SIEM"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["HIGH"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "high_sns" {
  count     = var.severity_filter_high ? 1 : 0
  rule      = aws_cloudwatch_event_rule.high[0].name
  target_id = "HighSNS"
  arn       = aws_sns_topic.high[0].arn
}

resource "aws_cloudwatch_event_target" "high_slack" {
  count     = var.severity_filter_high ? 1 : 0
  rule      = aws_cloudwatch_event_rule.high[0].name
  target_id = "HighSlack"
  arn       = aws_lambda_function.slack_notifier.arn
}

resource "aws_cloudwatch_event_target" "high_siem" {
  count     = var.severity_filter_high ? 1 : 0
  rule      = aws_cloudwatch_event_rule.high[0].name
  target_id = "HighSIEM"
  arn       = aws_lambda_function.siem_forwarder.arn
}

# --- MEDIUM: SNS + Slack ---

resource "aws_cloudwatch_event_rule" "medium" {
  count       = var.severity_filter_medium ? 1 : 0
  name        = "${var.environment}-securityhub-medium-findings"
  description = "Routes MEDIUM Security Hub findings to SNS and Slack"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["MEDIUM"] }
        RecordState = ["ACTIVE"]
        Workflow    = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "medium_sns" {
  count     = var.severity_filter_medium ? 1 : 0
  rule      = aws_cloudwatch_event_rule.medium[0].name
  target_id = "MediumSNS"
  arn       = aws_sns_topic.medium[0].arn
}

resource "aws_cloudwatch_event_target" "medium_slack" {
  count     = var.severity_filter_medium ? 1 : 0
  rule      = aws_cloudwatch_event_rule.medium[0].name
  target_id = "MediumSlack"
  arn       = aws_lambda_function.slack_notifier.arn
}

# --- ALL active findings → Kinesis Firehose (raw archive for SIEM) ---

resource "aws_cloudwatch_event_rule" "all_findings_stream" {
  name        = "${var.environment}-securityhub-all-findings"
  description = "Streams all active Security Hub findings to Kinesis Firehose for SIEM archival"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "all_findings_firehose" {
  rule      = aws_cloudwatch_event_rule.all_findings_stream.name
  target_id = "AllFindingsFirehose"
  arn       = aws_kinesis_firehose_delivery_stream.siem.arn
  role_arn  = aws_iam_role.eventbridge_firehose.arn
}

# --- IAM: EventBridge → Firehose ---

resource "aws_iam_role" "eventbridge_firehose" {
  name = "${var.environment}-eventbridge-firehose-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "events.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "eventbridge_firehose" {
  name = "firehose-put"
  role = aws_iam_role.eventbridge_firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["firehose:PutRecord", "firehose:PutRecordBatch"]
      Resource = aws_kinesis_firehose_delivery_stream.siem.arn
    }]
  })
}

# --- Lambda invocation permissions from EventBridge ---

resource "aws_lambda_permission" "eventbridge_slack" {
  statement_id  = "AllowEventBridgeSlack"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_notifier.function_name
  principal     = "events.amazonaws.com"
  source_arn    = "arn:aws:events:${local.region}:${local.account_id}:rule/*"
}

resource "aws_lambda_permission" "eventbridge_remediation" {
  statement_id  = "AllowEventBridgeRemediation"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation.function_name
  principal     = "events.amazonaws.com"
  source_arn    = "arn:aws:events:${local.region}:${local.account_id}:rule/*"
}

resource "aws_lambda_permission" "eventbridge_siem" {
  statement_id  = "AllowEventBridgeSIEM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.siem_forwarder.function_name
  principal     = "events.amazonaws.com"
  source_arn    = "arn:aws:events:${local.region}:${local.account_id}:rule/*"
}
