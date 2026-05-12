terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.0"
    }
  }

  # Uncomment and fill in values to enable remote state
  # backend "s3" {
  #   bucket         = "<your-state-bucket>"
  #   key            = "security-hub-posture/terraform.tfstate"
  #   region         = "us-east-1"
  #   dynamodb_table = "terraform-state-lock"
  #   encrypt        = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.common_tags
  }
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.id

  common_tags = {
    Project     = "security-hub-posture"
    Environment = var.environment
    Owner       = var.owner_email
    ManagedBy   = "terraform"
  }

  # SSM parameter name prefix for storing sensitive values
  ssm_prefix = "/security-hub-posture/${var.environment}"
}
