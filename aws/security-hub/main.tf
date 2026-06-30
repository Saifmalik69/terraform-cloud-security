# =============================================================================
# SECURITY HUB MODULE - Cloud Security Posture Management (CSPM)
# =============================================================================
# CONCEPT: Security Hub is AWS's built-in CSPM tool.
# It continuously checks your AWS config against security best practices
# and gives you a security score.
#
# WHAT IT CHECKS (Standards we enable):
#   1. CIS AWS Foundations Benchmark v1.4
#      → 58 checks e.g. "Is MFA enabled on root account?"
#   2. AWS Foundational Security Best Practices
#      → 200+ checks across all AWS services
#   3. PCI DSS v3.2.1 (if handling card data)
#
# HOW IT WORKS:
#   Security Hub → aggregates findings from:
#   - GuardDuty (threat detection)
#   - Inspector (vulnerability scanning)
#   - Macie (sensitive data discovery)
#   - Config (configuration compliance)
#   - IAM Access Analyzer
# =============================================================================

# Enable Security Hub
resource "aws_securityhub_account" "main" {}

# =============================================================================
# CIS AWS FOUNDATIONS BENCHMARK
# =============================================================================
# The CIS Benchmark is the gold standard for AWS security configuration.
# Enabling this means AWS will continuously check 58 controls and alert you.
resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0"
  depends_on    = [aws_securityhub_account.main]
}

# AWS Foundational Security Best Practices
resource "aws_securityhub_standards_subscription" "aws_foundational" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.main]
}

# =============================================================================
# GUARDDUTY - AI-powered threat detection
# =============================================================================
# GuardDuty analyzes:
# - CloudTrail logs (API calls)
# - VPC Flow Logs (network traffic)
# - DNS logs
# - S3 data events
# And uses ML to detect: crypto mining, credential compromise, port scanning,
# data exfiltration, C2 communication, etc.
resource "aws_guardduty_detector" "main" {
  enable = true

  datasources {
    s3_logs {
      enable = true # Detect threats in S3 access patterns
    }
    kubernetes {
      audit_logs {
        enable = true # If you use EKS
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true # Scan EBS volumes for malware when threat detected
        }
      }
    }
  }

  # How often GuardDuty updates its findings
  finding_publishing_frequency = "FIFTEEN_MINUTES"

  tags = {
    Name = "${var.environment}-guardduty"
  }
}

# =============================================================================
# AWS CONFIG - Configuration compliance monitoring
# =============================================================================
# Config records the configuration of every AWS resource over time.
# It's like version control for your infrastructure config.
# When something changes, Config records what changed, when, and who changed it.

resource "aws_config_configuration_recorder" "main" {
  name     = "${var.environment}-config-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true # Record ALL resource types
    include_global_resource_types = true # Include IAM, Route53 (global resources)
  }
}

resource "aws_config_delivery_channel" "main" {
  name           = "${var.environment}-config-delivery"
  s3_bucket_name = aws_s3_bucket.config.bucket
  depends_on     = [aws_config_configuration_recorder.main]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.main]
}

# S3 bucket for Config to store snapshots
resource "aws_s3_bucket" "config" {
  bucket        = "${var.environment}-aws-config-${data.aws_caller_identity.current.account_id}"
  force_destroy = false # Protect against accidental deletion

  tags = {
    Name    = "${var.environment}-config-bucket"
    Purpose = "AWS Config configuration history"
  }
}

# Block ALL public access to the Config bucket
resource "aws_s3_bucket_public_access_block" "config" {
  bucket = aws_s3_bucket.config.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable versioning on Config bucket
resource "aws_s3_bucket_versioning" "config" {
  bucket = aws_s3_bucket.config.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Encrypt Config bucket with KMS
resource "aws_s3_bucket_server_side_encryption_configuration" "config" {
  bucket = aws_s3_bucket.config.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = data.aws_kms_key.s3.arn
    }
    bucket_key_enabled = true # Reduces KMS API calls = cost saving
  }
}

# IAM Role for Config service
resource "aws_iam_role" "config" {
  name = "${var.environment}-config-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

# =============================================================================
# CONFIG RULES - Specific compliance checks
# =============================================================================
# These are automated compliance checks that run on a schedule or when
# config changes. Green = compliant, Red = violation found.

# Check: All EBS volumes must be encrypted
resource "aws_config_config_rule" "ebs_encryption" {
  name        = "${var.environment}-ebs-encryption-check"
  description = "Checks that Amazon EBS volumes that are in an attached state are encrypted"

  source {
    owner             = "AWS"
    source_identifier = "ENCRYPTED_VOLUMES" # AWS managed rule
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Check: S3 buckets must not be publicly accessible
resource "aws_config_config_rule" "s3_public_access" {
  name        = "${var.environment}-s3-no-public-access"
  description = "Checks that S3 buckets do not allow public access"

  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Check: IAM root account must not have active access keys
resource "aws_config_config_rule" "root_no_access_keys" {
  name        = "${var.environment}-root-no-access-keys"
  description = "Checks that root account does not have access keys"

  source {
    owner             = "AWS"
    source_identifier = "IAM_ROOT_ACCESS_KEY_CHECK"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Check: MFA enabled on root account
resource "aws_config_config_rule" "root_mfa" {
  name        = "${var.environment}-root-mfa-enabled"
  description = "Checks that MFA is enabled for root account"

  source {
    owner             = "AWS"
    source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Check: CloudTrail must be enabled
resource "aws_config_config_rule" "cloudtrail_enabled" {
  name        = "${var.environment}-cloudtrail-enabled"
  description = "Checks that CloudTrail is enabled in this region"

  source {
    owner             = "AWS"
    source_identifier = "CLOUD_TRAIL_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# Check: VPC Flow Logs must be enabled
resource "aws_config_config_rule" "vpc_flow_logs" {
  name        = "${var.environment}-vpc-flow-logs-enabled"
  description = "Checks that VPC Flow Logs are enabled for all VPCs"

  source {
    owner             = "AWS"
    source_identifier = "VPC_FLOW_LOGS_ENABLED"
  }

  depends_on = [aws_config_configuration_recorder_status.main]
}

# =============================================================================
# DATA SOURCES
# =============================================================================
data "aws_caller_identity" "current" {}
data "aws_kms_key" "s3" {
  key_id = "alias/${var.environment}-s3"
}

# =============================================================================
# OUTPUTS
# =============================================================================
output "guardduty_detector_id" {
  value = aws_guardduty_detector.main.id
}

output "config_bucket_name" {
  value = aws_s3_bucket.config.bucket
}
