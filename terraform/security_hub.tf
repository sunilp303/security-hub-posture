resource "aws_securityhub_account" "main" {}

# --- Compliance standards ---

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "pci" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/pci-dss/v/3.2.1"
  depends_on    = [aws_securityhub_account.main]
}

# --- Native AWS product integrations ---
# Each service publishes findings automatically once enabled; these subscriptions
# register the product ARN so findings appear under the correct provider in Security Hub.

resource "aws_securityhub_product_subscription" "guardduty" {
  count       = var.enable_guardduty ? 1 : 0
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/guardduty"
  depends_on  = [aws_securityhub_account.main]
}

resource "aws_securityhub_product_subscription" "inspector" {
  count       = var.enable_inspector ? 1 : 0
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/inspector"
  depends_on  = [aws_securityhub_account.main]
}

resource "aws_securityhub_product_subscription" "macie" {
  count       = var.enable_macie ? 1 : 0
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/macie"
  depends_on  = [aws_securityhub_account.main]
}

resource "aws_securityhub_product_subscription" "iam_access_analyzer" {
  count       = var.enable_iam_analyzer ? 1 : 0
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/access-analyzer"
  depends_on  = [aws_securityhub_account.main]
}

resource "aws_securityhub_product_subscription" "firewall_manager" {
  count       = var.enable_firewall_manager ? 1 : 0
  product_arn = "arn:aws:securityhub:${var.aws_region}::product/aws/firewall-manager"
  depends_on  = [aws_securityhub_account.main]
}
