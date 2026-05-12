variable "aws_region" {
  description = "AWS region to deploy resources"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "prod"
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod"
  }
}

variable "owner_email" {
  description = "Email address of the team or person owning this deployment"
  type        = string
}

variable "notification_email" {
  description = "Email address to receive SNS security alert notifications"
  type        = string
}

variable "slack_webhook_url" {
  description = "Slack incoming webhook URL for security notifications"
  type        = string
  sensitive   = true
  default     = ""
}

# --- Feature flags ---

variable "enable_guardduty" {
  description = "Enable Amazon GuardDuty and integration with Security Hub"
  type        = bool
  default     = true
}

variable "enable_inspector" {
  description = "Enable Amazon Inspector v2 and integration with Security Hub"
  type        = bool
  default     = true
}

variable "enable_macie" {
  description = "Enable Amazon Macie and integration with Security Hub"
  type        = bool
  default     = true
}

variable "enable_iam_analyzer" {
  description = "Enable IAM Access Analyzer and integration with Security Hub"
  type        = bool
  default     = true
}

variable "enable_firewall_manager" {
  description = "Enable AWS Firewall Manager WAF policy (requires Organizations delegated admin)"
  type        = bool
  default     = false
}

# --- Severity routing toggles ---

variable "severity_filter_critical" {
  description = "Enable EventBridge rule routing CRITICAL findings"
  type        = bool
  default     = true
}

variable "severity_filter_high" {
  description = "Enable EventBridge rule routing HIGH findings"
  type        = bool
  default     = true
}

variable "severity_filter_medium" {
  description = "Enable EventBridge rule routing MEDIUM findings"
  type        = bool
  default     = true
}

# --- Third-party ingestion ---

variable "third_party_api_key" {
  description = "API key used to authenticate third-party ASFF finding submissions to the API Gateway endpoint"
  type        = string
  sensitive   = true
  default     = ""
}

# --- SIEM ---

variable "siem_type" {
  description = "SIEM integration type: splunk, elastic, or none"
  type        = string
  default     = "none"
  validation {
    condition     = contains(["splunk", "elastic", "none"], var.siem_type)
    error_message = "siem_type must be one of: splunk, elastic, none"
  }
}

variable "splunk_hec_url" {
  description = "Splunk HEC endpoint URL (e.g. https://splunk.example.com:8088/services/collector)"
  type        = string
  default     = ""
}

variable "splunk_hec_token" {
  description = "Splunk HEC token for authentication"
  type        = string
  sensitive   = true
  default     = ""
}

variable "elastic_endpoint" {
  description = "Elasticsearch/OpenSearch endpoint URL"
  type        = string
  default     = ""
}

variable "elastic_api_key" {
  description = "Elasticsearch API key for authentication"
  type        = string
  sensitive   = true
  default     = ""
}

# --- SOAR ---

variable "soar_webhook_url" {
  description = "For PagerDuty: the 32-char Events API v2 integration key (routing key) — NOT the URL (endpoint is hardcoded). For ServiceNow: the full webhook endpoint URL."
  type        = string
  sensitive   = true
  default     = ""
}

variable "soar_type" {
  description = "SOAR integration type: pagerduty, servicenow, or none"
  type        = string
  default     = "none"
  validation {
    condition     = contains(["pagerduty", "servicenow", "none"], var.soar_type)
    error_message = "soar_type must be one of: pagerduty, servicenow, none"
  }
}

# --- XDR ---

variable "xdr_type" {
  description = "XDR integration type: crowdstrike or none"
  type        = string
  default     = "none"
  validation {
    condition     = contains(["crowdstrike", "none"], var.xdr_type)
    error_message = "xdr_type must be one of: crowdstrike, none"
  }
}

variable "crowdstrike_api_url" {
  description = "CrowdStrike Falcon API base URL"
  type        = string
  default     = "https://api.crowdstrike.com"
}

variable "crowdstrike_client_id" {
  description = "CrowdStrike Falcon API client ID"
  type        = string
  sensitive   = true
  default     = ""
}

variable "crowdstrike_client_secret" {
  description = "CrowdStrike Falcon API client secret"
  type        = string
  sensitive   = true
  default     = ""
}

# --- State backend ---

variable "terraform_state_bucket" {
  description = "S3 bucket name for Terraform remote state (must already exist)"
  type        = string
  default     = ""
}

variable "terraform_state_lock_table" {
  description = "DynamoDB table name for Terraform state locking (must already exist)"
  type        = string
  default     = "terraform-state-lock"
}
