# --- Lambda log groups ---

resource "aws_cloudwatch_log_group" "slack_notifier" {
  name              = "/aws/lambda/${var.environment}-slack-notifier"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_group" "remediation" {
  name              = "/aws/lambda/${var.environment}-remediation"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_group" "siem_forwarder" {
  name              = "/aws/lambda/${var.environment}-siem-forwarder"
  retention_in_days = 14
}

resource "aws_cloudwatch_log_group" "third_party_forwarder" {
  name              = "/aws/lambda/${var.environment}-third-party-forwarder"
  retention_in_days = 14
}

# --- Metric filters: count Security Hub findings by severity ---

resource "aws_cloudwatch_log_metric_filter" "critical_findings" {
  name           = "${var.environment}-critical-findings"
  log_group_name = aws_cloudwatch_log_group.slack_notifier.name
  pattern        = "{ $.severity = \"CRITICAL\" }"

  metric_transformation {
    name      = "CriticalFindingsProcessed"
    namespace = "SecurityHub/Posture"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "high_findings" {
  name           = "${var.environment}-high-findings"
  log_group_name = aws_cloudwatch_log_group.slack_notifier.name
  pattern        = "{ $.severity = \"HIGH\" }"

  metric_transformation {
    name      = "HighFindingsProcessed"
    namespace = "SecurityHub/Posture"
    value     = "1"
  }
}

# --- Alarm: spike in CRITICAL findings ---

resource "aws_cloudwatch_metric_alarm" "critical_finding_spike" {
  count               = var.severity_filter_critical ? 1 : 0
  alarm_name          = "${var.environment}-critical-finding-spike"
  alarm_description   = "More than 10 CRITICAL findings in 5 minutes — possible active attack"
  metric_name         = "CriticalFindingsProcessed"
  namespace           = "SecurityHub/Posture"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 10
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.critical[0].arn]
  ok_actions          = [aws_sns_topic.critical[0].arn]
}

# --- Metric filter: count remediation handler errors from structured logs ---
# The remediation Lambda catches all exceptions internally and always returns successfully,
# so AWS/Lambda.Errors (runtime crashes) never fires. Use a log-based metric instead.

resource "aws_cloudwatch_log_metric_filter" "remediation_handler_errors" {
  name           = "${var.environment}-remediation-handler-errors"
  log_group_name = aws_cloudwatch_log_group.remediation.name
  pattern        = "{ $.status = \"error\" }"

  metric_transformation {
    name      = "RemediationHandlerErrors"
    namespace = "SecurityHub/Posture"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "remediation_errors" {
  alarm_name          = "${var.environment}-remediation-lambda-errors"
  alarm_description   = "Remediation Lambda logged errors — review CloudWatch logs"
  metric_name         = "RemediationHandlerErrors"
  namespace           = "SecurityHub/Posture"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 5
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  alarm_actions = var.severity_filter_high ? [aws_sns_topic.high[0].arn] : []
}

# --- Alarm: Firehose delivery failures ---

resource "aws_cloudwatch_metric_alarm" "firehose_delivery_failures" {
  alarm_name          = "${var.environment}-firehose-delivery-failures"
  alarm_description   = "Kinesis Firehose is failing to deliver findings to S3"
  metric_name         = "DeliveryToS3.DataFreshness"
  namespace           = "AWS/Firehose"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 2
  threshold           = 900
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"

  dimensions = {
    DeliveryStreamName = aws_kinesis_firehose_delivery_stream.siem.name
  }

  alarm_actions = var.severity_filter_high ? [aws_sns_topic.high[0].arn] : []
}

# --- CloudWatch Dashboard ---

resource "aws_cloudwatch_dashboard" "security_hub" {
  dashboard_name = "${var.environment}-SecurityHub-Overview"

  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 8
        height = 6
        properties = {
          title  = "CRITICAL Findings (5-min sum)"
          view   = "timeSeries"
          period = 300
          metrics = [
            ["SecurityHub/Posture", "CriticalFindingsProcessed", { stat = "Sum", color = "#d62728" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 8
        y      = 0
        width  = 8
        height = 6
        properties = {
          title  = "HIGH Findings (5-min sum)"
          view   = "timeSeries"
          period = 300
          metrics = [
            ["SecurityHub/Posture", "HighFindingsProcessed", { stat = "Sum", color = "#ff7f0e" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 16
        y      = 0
        width  = 8
        height = 6
        properties = {
          title  = "Remediation Lambda — Invocations vs Errors"
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.remediation.function_name, { stat = "Sum" }],
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.remediation.function_name, { stat = "Sum", color = "#d62728" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 0
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Firehose Delivery Freshness (seconds)"
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/Firehose", "DeliveryToS3.DataFreshness", "DeliveryStreamName", aws_kinesis_firehose_delivery_stream.siem.name, { stat = "Maximum" }]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 6
        width  = 12
        height = 6
        properties = {
          title  = "Slack Notifier — Invocations vs Errors"
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/Lambda", "Invocations", "FunctionName", aws_lambda_function.slack_notifier.function_name, { stat = "Sum" }],
            ["AWS/Lambda", "Errors", "FunctionName", aws_lambda_function.slack_notifier.function_name, { stat = "Sum", color = "#d62728" }]
          ]
        }
      }
    ]
  })
}
