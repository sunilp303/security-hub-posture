# API Gateway REST API — receives ASFF findings from any third-party tool.
# Third-party tools POST JSON payloads to POST /findings with an x-api-key header.
# The Lambda forwarder validates ASFF fields and calls BatchImportFindings.

# Grants API Gateway permission to write access logs to CloudWatch.
# aws_api_gateway_account is account-global — only one can exist per account.
resource "aws_iam_role" "apigw_cloudwatch" {
  name = "${var.environment}-apigw-cloudwatch-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "apigateway.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "apigw_cloudwatch" {
  role       = aws_iam_role.apigw_cloudwatch.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonAPIGatewayPushToCloudWatchLogs"
}

resource "aws_api_gateway_account" "main" {
  cloudwatch_role_arn = aws_iam_role.apigw_cloudwatch.arn
  depends_on          = [aws_iam_role_policy_attachment.apigw_cloudwatch]
}

resource "aws_api_gateway_rest_api" "third_party" {
  name        = "${var.environment}-security-hub-ingestion"
  description = "Receives ASFF findings from third-party security tools and forwards to Security Hub"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_resource" "findings" {
  rest_api_id = aws_api_gateway_rest_api.third_party.id
  parent_id   = aws_api_gateway_rest_api.third_party.root_resource_id
  path_part   = "findings"
}

resource "aws_api_gateway_method" "post_findings" {
  rest_api_id      = aws_api_gateway_rest_api.third_party.id
  resource_id      = aws_api_gateway_resource.findings.id
  http_method      = "POST"
  authorization    = "NONE"
  api_key_required = true
}

resource "aws_api_gateway_integration" "post_findings_lambda" {
  rest_api_id             = aws_api_gateway_rest_api.third_party.id
  resource_id             = aws_api_gateway_resource.findings.id
  http_method             = aws_api_gateway_method.post_findings.http_method
  integration_http_method = "POST"
  type                    = "AWS_PROXY"
  uri                     = aws_lambda_function.third_party_forwarder.invoke_arn
}

resource "aws_api_gateway_method_response" "post_findings_200" {
  rest_api_id = aws_api_gateway_rest_api.third_party.id
  resource_id = aws_api_gateway_resource.findings.id
  http_method = aws_api_gateway_method.post_findings.http_method
  status_code = "200"
}

resource "aws_api_gateway_deployment" "main" {
  rest_api_id = aws_api_gateway_rest_api.third_party.id

  depends_on = [
    aws_api_gateway_integration.post_findings_lambda,
  ]

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_api_gateway_stage" "v1" {
  rest_api_id   = aws_api_gateway_rest_api.third_party.id
  deployment_id = aws_api_gateway_deployment.main.id
  stage_name    = "v1"

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.apigw.arn
    format          = "$context.requestId $context.httpMethod $context.resourcePath $context.status $context.responseLength $context.error.message"
  }
}

resource "aws_cloudwatch_log_group" "apigw" {
  name              = "/aws/apigateway/${var.environment}-security-hub-ingestion"
  retention_in_days = 14
}

# --- API Key + Usage Plan ---

resource "aws_api_gateway_api_key" "ingest" {
  name    = "${var.environment}-third-party-ingest-key"
  enabled = true
}

resource "aws_api_gateway_usage_plan" "ingest" {
  name = "${var.environment}-ingest-usage-plan"

  api_stages {
    api_id = aws_api_gateway_rest_api.third_party.id
    stage  = aws_api_gateway_stage.v1.stage_name
  }

  throttle_settings {
    burst_limit = 50
    rate_limit  = 20
  }

  quota_settings {
    limit  = 10000
    period = "DAY"
  }
}

resource "aws_api_gateway_usage_plan_key" "ingest" {
  key_id        = aws_api_gateway_api_key.ingest.id
  key_type      = "API_KEY"
  usage_plan_id = aws_api_gateway_usage_plan.ingest.id
}
