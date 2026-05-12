resource "aws_accessanalyzer_analyzer" "account" {
  count         = var.enable_iam_analyzer ? 1 : 0
  analyzer_name = "${var.environment}-account-analyzer"
  type          = "ACCOUNT"
}
