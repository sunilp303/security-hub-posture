# --- SNS topics per severity tier ---

resource "aws_sns_topic" "critical" {
  count             = var.severity_filter_critical ? 1 : 0
  name              = "${var.environment}-securityhub-critical"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic" "high" {
  count             = var.severity_filter_high ? 1 : 0
  name              = "${var.environment}-securityhub-high"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic" "medium" {
  count             = var.severity_filter_medium ? 1 : 0
  name              = "${var.environment}-securityhub-medium"
  kms_master_key_id = "alias/aws/sns"
}

# --- Email subscriptions ---

resource "aws_sns_topic_subscription" "critical_email" {
  count     = var.severity_filter_critical ? 1 : 0
  topic_arn = aws_sns_topic.critical[0].arn
  protocol  = "email"
  endpoint  = var.notification_email
}

resource "aws_sns_topic_subscription" "high_email" {
  count     = var.severity_filter_high ? 1 : 0
  topic_arn = aws_sns_topic.high[0].arn
  protocol  = "email"
  endpoint  = var.notification_email
}

resource "aws_sns_topic_subscription" "medium_email" {
  count     = var.severity_filter_medium ? 1 : 0
  topic_arn = aws_sns_topic.medium[0].arn
  protocol  = "email"
  endpoint  = var.notification_email
}

# --- SNS topic policies: allow EventBridge to publish ---

data "aws_iam_policy_document" "sns_eventbridge_critical" {
  count = var.severity_filter_critical ? 1 : 0
  statement {
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.critical[0].arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "sns_eventbridge_high" {
  count = var.severity_filter_high ? 1 : 0
  statement {
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.high[0].arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "sns_eventbridge_medium" {
  count = var.severity_filter_medium ? 1 : 0
  statement {
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.medium[0].arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_sns_topic_policy" "critical" {
  count  = var.severity_filter_critical ? 1 : 0
  arn    = aws_sns_topic.critical[0].arn
  policy = data.aws_iam_policy_document.sns_eventbridge_critical[0].json
}

resource "aws_sns_topic_policy" "high" {
  count  = var.severity_filter_high ? 1 : 0
  arn    = aws_sns_topic.high[0].arn
  policy = data.aws_iam_policy_document.sns_eventbridge_high[0].json
}

resource "aws_sns_topic_policy" "medium" {
  count  = var.severity_filter_medium ? 1 : 0
  arn    = aws_sns_topic.medium[0].arn
  policy = data.aws_iam_policy_document.sns_eventbridge_medium[0].json
}
