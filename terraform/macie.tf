resource "aws_macie2_account" "main" {
  count                        = var.enable_macie ? 1 : 0
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  status                       = "ENABLED"
}

resource "aws_macie2_classification_job" "s3_scan" {
  count    = var.enable_macie ? 1 : 0
  job_type = "SCHEDULED"
  name     = "${var.environment}-s3-sensitive-data-scan"

  schedule_frequency {
    weekly_schedule = "MONDAY"
  }

  s3_job_definition {
    bucket_criteria {
      includes {
        and {
          simple_criterion {
            comparator = "NE"
            key        = "S3_BUCKET_NAME"
            values     = ["__placeholder__"]
          }
        }
      }
    }
  }

  depends_on = [aws_macie2_account.main]
}
