# =============================================================================
# LOGS MODULE - CloudTrail (API Audit Log) + VPC Flow Logs
# =============================================================================
# CONCEPT: Logging is the foundation of security operations.
# Without logs you can't:
#   - Detect attacks (no evidence)
#   - Investigate incidents (no timeline)
#   - Meet compliance requirements (ISO 27001, PCI, HIPAA all require logs)
#
# CLOUDTRAIL: Records every API call made in your AWS account.
#   Who: which IAM identity made the call
#   What: which API action (e.g., DeleteBucket, CreateUser, RunInstances)
#   When: timestamp
#   Where: source IP address
#   Result: success or failure
#
# This is your most important forensic data source.
# =============================================================================

# S3 bucket to store CloudTrail logs
resource "aws_s3_bucket" "cloudtrail" {
  bucket        = "${var.environment}-cloudtrail-logs-${var.account_id}"
  force_destroy = false # Protect logs from accidental deletion

  tags = {
    Name      = "${var.environment}-cloudtrail-logs"
    DataClass = "Sensitive"
    Retention = "7years"
  }
}

# CRITICAL: Block all public access
resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable Object Lock: prevents log deletion for compliance
# WORM = Write Once Read Many (required for some compliance frameworks)
resource "aws_s3_bucket_object_lock_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    default_retention {
      mode = "COMPLIANCE" # Even root account can't delete during retention period
      days = 2555         # 7 years (PCI DSS requirement)
    }
  }
}

# Versioning: keep all versions of log files
resource "aws_s3_bucket_versioning" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt with KMS
resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

# Bucket policy: only CloudTrail can write to this bucket
resource "aws_s3_bucket_policy" "cloudtrail" {
  bucket = aws_s3_bucket.cloudtrail.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = "arn:aws:s3:::${aws_s3_bucket.cloudtrail.bucket}"
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "arn:aws:s3:::${aws_s3_bucket.cloudtrail.bucket}/AWSLogs/${var.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      },
      {
        # DENY: no one can delete CloudTrail logs (even admins)
        Sid       = "DenyDeleteCloudTrailLogs"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion"
        ]
        Resource = "arn:aws:s3:::${aws_s3_bucket.cloudtrail.bucket}/*"
      },
      {
        # DENY: logs must be encrypted (reject unencrypted puts)
        Sid       = "DenyUnencryptedUploads"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "s3:PutObject"
        Resource  = "arn:aws:s3:::${aws_s3_bucket.cloudtrail.bucket}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = "aws:kms"
          }
        }
      }
    ]
  })
}

# =============================================================================
# CLOUDTRAIL - The actual trail (multi-region, management + data events)
# =============================================================================
resource "aws_cloudtrail" "main" {
  name                          = "${var.environment}-security-trail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail.id
  kms_key_id                    = var.kms_key_arn
  include_global_service_events = true # IAM, STS, Route53 (global services)
  is_multi_region_trail         = true # Capture events from ALL regions
  enable_log_file_validation    = true # Detect if log files are tampered with

  # Also send to CloudWatch Logs for real-time alerting
  cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn  = aws_iam_role.cloudtrail_cloudwatch.arn

  # Data events: log S3 object-level API calls (GetObject, PutObject, DeleteObject)
  # Essential for detecting data exfiltration
  event_selector {
    read_write_type           = "All"
    include_management_events = true

    data_resource {
      type   = "AWS::S3::Object"
      values = ["arn:aws:s3:::"] # All S3 buckets
    }
  }

  tags = {
    Name = "${var.environment}-cloudtrail"
  }

  depends_on = [aws_s3_bucket_policy.cloudtrail]
}

# CloudWatch Log Group for CloudTrail
resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = "/aws/cloudtrail/${var.environment}"
  retention_in_days = 365 # 1 year hot storage, then in S3 for long-term
  kms_key_id        = var.kms_key_arn

  tags = {
    Name = "${var.environment}-cloudtrail-logs"
  }
}

# IAM Role for CloudTrail to write to CloudWatch
resource "aws_iam_role" "cloudtrail_cloudwatch" {
  name = "${var.environment}-cloudtrail-cloudwatch-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "cloudtrail_cloudwatch" {
  name = "${var.environment}-cloudtrail-cloudwatch-policy"
  role = aws_iam_role.cloudtrail_cloudwatch.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ]
      Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
    }]
  })
}

# =============================================================================
# CLOUDWATCH ALARMS - Alert on suspicious CloudTrail events
# =============================================================================
# These are real-time alerts on specific API calls.
# CIS Benchmark requires several of these.

resource "aws_cloudwatch_metric_alarm" "root_account_usage" {
  alarm_name          = "${var.environment}-root-account-usage"
  alarm_description   = "CRITICAL: Root account was used - investigate immediately"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "RootAccountUsage"
  namespace           = "CloudTrailMetrics"
  period              = 300 # 5 minutes
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "unauthorized_api_calls" {
  alarm_name          = "${var.environment}-unauthorized-api-calls"
  alarm_description   = "HIGH: Multiple unauthorized API calls detected"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "UnauthorizedAPICalls"
  namespace           = "CloudTrailMetrics"
  period              = 300
  statistic           = "Sum"
  threshold           = 10 # Alert if 10+ unauthorized calls in 5 minutes
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "iam_policy_changes" {
  alarm_name          = "${var.environment}-iam-policy-changes"
  alarm_description   = "HIGH: IAM policy was created/modified/deleted"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "IAMPolicyChanges"
  namespace           = "CloudTrailMetrics"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "cloudtrail_changes" {
  alarm_name          = "${var.environment}-cloudtrail-changes"
  alarm_description   = "CRITICAL: Someone modified or stopped CloudTrail"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "CloudTrailChanges"
  namespace           = "CloudTrailMetrics"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  treat_missing_data  = "notBreaching"

  alarm_actions = [aws_sns_topic.security_alerts.arn]
}

# =============================================================================
# SNS TOPIC - Where security alerts get sent
# =============================================================================
resource "aws_sns_topic" "security_alerts" {
  name              = "${var.environment}-security-alerts"
  kms_master_key_id = "alias/aws/sns" # Encrypt SNS messages

  tags = {
    Name = "${var.environment}-security-alerts"
  }
}

# Subscribe your security team email to alerts
resource "aws_sns_topic_subscription" "security_email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = "security@kaizenhive.com" # Change to your email
}

# =============================================================================
# OUTPUTS
# =============================================================================
output "cloudtrail_bucket_name" {
  value = aws_s3_bucket.cloudtrail.bucket
}

output "cloudtrail_arn" {
  value = aws_cloudtrail.main.arn
}

output "security_alerts_topic_arn" {
  value = aws_sns_topic.security_alerts.arn
}
