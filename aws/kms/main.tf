# =============================================================================
# KMS MODULE - AWS Key Management Service
# =============================================================================
# KMS manages encryption keys for all your AWS services.
#
# WHY THIS MATTERS FOR THE JD:
#   "Encryption (at rest, in transit, key management)" - this IS key management.
#
# SECURITY CONCEPT - Customer Managed Keys (CMK):
#   AWS has two types of keys:
#   1. AWS Managed Keys - AWS controls them, you can't audit who used them
#   2. Customer Managed Keys (CMK) - YOU control them, full audit trail
#   We always use CMKs for sensitive data. Compliance requires it.
#
# We create SEPARATE keys for each service because:
#   - Blast radius reduction: if one key is compromised, others are safe
#   - Audit clarity: CloudTrail shows exactly which service decrypted what
#   - Compliance: some frameworks require per-service key separation
# =============================================================================

# --- KEY 1: CloudTrail Logs ---
# CloudTrail records every API call in your AWS account.
# We encrypt it so even AWS admins can't read your audit logs.
resource "aws_kms_key" "cloudtrail" {
  description             = "KMS key for CloudTrail log encryption"
  deletion_window_in_days = 30   # Key isn't deleted immediately - 30 day safety window
  enable_key_rotation     = true # CRITICAL: rotates key material every year automatically

  # Key Policy: who can USE this key
  # This is different from IAM - key policy is the primary access control for KMS
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Statement 1: Root account has full control
        # Without this, you could lock yourself out permanently
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        # Statement 2: CloudTrail service is allowed to use this key
        # Services need explicit permission even if they're AWS services
        Sid    = "AllowCloudTrail"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action = [
          "kms:GenerateDataKey", # CloudTrail uses this to encrypt each log file
          "kms:DescribeKey"      # Lets CloudTrail verify the key exists
        ]
        Resource = "*"
      },
      {
        # Statement 3: Security team can decrypt to read logs
        # They can read but NOT manage the key itself
        Sid    = "AllowSecurityTeamDecrypt"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/SecurityAuditRole"
        }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Name    = "${var.environment}-cloudtrail-kms-key"
    Purpose = "CloudTrail log encryption"
  }
}

# Human-readable alias for the key (keys have ugly IDs like key/abc123...)
resource "aws_kms_alias" "cloudtrail" {
  name          = "alias/${var.environment}-cloudtrail"
  target_key_id = aws_kms_key.cloudtrail.key_id
}

# --- KEY 2: CloudWatch Logs (VPC Flow Logs go here) ---
resource "aws_kms_key" "cloudwatch" {
  description             = "KMS key for CloudWatch Logs encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        # CloudWatch Logs service needs these specific permissions
        Sid    = "AllowCloudWatchLogs"
        Effect = "Allow"
        Principal = {
          Service = "logs.${var.aws_region}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey",
          "kms:DescribeKey"
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            # Only allow from THIS account's log groups - prevents cross-account abuse
            "kms:EncryptionContext:aws:logs:arn" = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:*"
          }
        }
      }
    ]
  })

  tags = {
    Name    = "${var.environment}-cloudwatch-kms-key"
    Purpose = "CloudWatch Logs encryption"
  }
}

resource "aws_kms_alias" "cloudwatch" {
  name          = "alias/${var.environment}-cloudwatch"
  target_key_id = aws_kms_key.cloudwatch.key_id
}

# --- KEY 3: S3 (General object storage) ---
resource "aws_kms_key" "s3" {
  description             = "KMS key for S3 bucket encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      }
    ]
  })

  tags = {
    Name    = "${var.environment}-s3-kms-key"
    Purpose = "S3 bucket encryption"
  }
}

resource "aws_kms_alias" "s3" {
  name          = "alias/${var.environment}-s3"
  target_key_id = aws_kms_key.s3.key_id
}

# --- KEY 4: Secrets Manager ---
# For storing DB passwords, API keys, etc. securely
resource "aws_kms_key" "secrets" {
  description             = "KMS key for Secrets Manager"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccess"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowSecretsManager"
        Effect = "Allow"
        Principal = {
          Service = "secretsmanager.amazonaws.com"
        }
        Action = [
          "kms:GenerateDataKey",
          "kms:Decrypt",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Name    = "${var.environment}-secrets-kms-key"
    Purpose = "Secrets Manager encryption"
  }
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${var.environment}-secrets"
  target_key_id = aws_kms_key.secrets.key_id
}

# =============================================================================
# DATA SOURCES (needed for account ID in key policies)
# =============================================================================
data "aws_caller_identity" "current" {}

# =============================================================================
# OUTPUTS - Values other modules can use
# =============================================================================
output "cloudtrail_key_arn" {
  description = "ARN of the CloudTrail KMS key"
  value       = aws_kms_key.cloudtrail.arn
}

output "cloudwatch_key_arn" {
  description = "ARN of the CloudWatch KMS key"
  value       = aws_kms_key.cloudwatch.arn
}

output "s3_key_arn" {
  description = "ARN of the S3 KMS key"
  value       = aws_kms_key.s3.arn
}

output "secrets_key_arn" {
  description = "ARN of the Secrets Manager KMS key"
  value       = aws_kms_key.secrets.arn
}
