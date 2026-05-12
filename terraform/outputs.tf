output "security_hub_arn" {
  description = "ARN of the Security Hub account resource"
  value       = "arn:aws:securityhub:${local.region}:${local.account_id}:hub/default"
}

output "sns_critical_arn" {
  description = "ARN of the CRITICAL severity SNS topic"
  value       = var.severity_filter_critical ? aws_sns_topic.critical[0].arn : ""
}

output "sns_high_arn" {
  description = "ARN of the HIGH severity SNS topic"
  value       = var.severity_filter_high ? aws_sns_topic.high[0].arn : ""
}

output "sns_medium_arn" {
  description = "ARN of the MEDIUM severity SNS topic"
  value       = var.severity_filter_medium ? aws_sns_topic.medium[0].arn : ""
}

output "eventbridge_critical_rule_arn" {
  description = "ARN of the CRITICAL findings EventBridge rule"
  value       = var.severity_filter_critical ? aws_cloudwatch_event_rule.critical[0].arn : ""
}

output "eventbridge_high_rule_arn" {
  description = "ARN of the HIGH findings EventBridge rule"
  value       = var.severity_filter_high ? aws_cloudwatch_event_rule.high[0].arn : ""
}

output "eventbridge_medium_rule_arn" {
  description = "ARN of the MEDIUM findings EventBridge rule"
  value       = var.severity_filter_medium ? aws_cloudwatch_event_rule.medium[0].arn : ""
}

output "third_party_api_url" {
  description = "API Gateway invoke URL for third-party ASFF finding submissions. POST to <url>/findings with x-api-key header."
  value       = "${aws_api_gateway_stage.v1.invoke_url}/findings"
}

output "third_party_api_key_id" {
  description = "ID of the API Gateway API key (retrieve value: aws apigateway get-api-key --api-key <id> --include-value)"
  value       = aws_api_gateway_api_key.ingest.id
}

output "firehose_stream_arn" {
  description = "ARN of the Kinesis Firehose delivery stream (all findings → S3 archive)"
  value       = aws_kinesis_firehose_delivery_stream.siem.arn
}

output "siem_archive_bucket" {
  description = "S3 bucket storing gzip-compressed finding archives for SIEM ingestion"
  value       = aws_s3_bucket.siem_archive.bucket
}

output "lambda_slack_notifier_arn" {
  description = "ARN of the Slack notifier Lambda"
  value       = aws_lambda_function.slack_notifier.arn
}

output "lambda_remediation_arn" {
  description = "ARN of the auto-remediation Lambda"
  value       = aws_lambda_function.remediation.arn
}

output "lambda_siem_forwarder_arn" {
  description = "ARN of the SIEM/SOAR/XDR forwarder Lambda"
  value       = aws_lambda_function.siem_forwarder.arn
}

output "lambda_third_party_forwarder_arn" {
  description = "ARN of the third-party ASFF ingestion Lambda"
  value       = aws_lambda_function.third_party_forwarder.arn
}

output "cloudwatch_dashboard_url" {
  description = "CloudWatch dashboard URL"
  value       = "https://${local.region}.console.aws.amazon.com/cloudwatch/home?region=${local.region}#dashboards:name=${aws_cloudwatch_dashboard.security_hub.dashboard_name}"
}
