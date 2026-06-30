# =============================================================================
# IAM MODULE - Identity & Access Management
# =============================================================================
# CONCEPT: IAM is the most critical security layer in AWS.
# More breaches happen through over-permissive IAM than network attacks.
#
# THE GOLDEN RULE: Least Privilege
#   Give ONLY the permissions needed, for ONLY the resources needed,
#   for ONLY the time needed.
#
# ROLES WE CREATE:
#   1. SecurityAuditRole   - Read-only access to security services (for SOC team)
#   2. SecurityAdminRole   - Full security admin (for security engineers)
#   3. AppServerRole       - What your EC2/ECS apps use (very restricted)
#   4. TerraformDeployRole - What Terraform uses to deploy (scoped to IaC)
# =============================================================================

# =============================================================================
# ROLE 1: Security Audit Role (SOC analysts - read only)
# =============================================================================
resource "aws_iam_role" "security_audit" {
  name        = "${var.environment}-SecurityAuditRole"
  description = "Read-only access for SOC analysts and security auditors"

  # Trust policy: who can ASSUME this role
  # Only identities in THIS account can use it (no cross-account by default)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.account_id}:root"
        }
        Action = "sts:AssumeRole"
        Condition = {
          # SECURITY: require MFA to assume this role
          Bool = {
            "aws:MultiFactorAuthPresent" = "true"
          }
          # SECURITY: only allow from approved IP ranges
          IpAddress = {
            "aws:SourceIp" = ["10.0.0.0/8", "172.16.0.0/12"]
          }
        }
      }
    ]
  })

  # Session duration: max 4 hours (short sessions = less risk if token stolen)
  max_session_duration = 14400

  tags = {
    Name    = "${var.environment}-SecurityAuditRole"
    Purpose = "SOC analyst read-only access"
  }
}

# Attach AWS managed SecurityAudit policy (read-only across all security services)
resource "aws_iam_role_policy_attachment" "security_audit_managed" {
  role       = aws_iam_role.security_audit.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

# Additional read permissions for Security Hub, GuardDuty findings
resource "aws_iam_role_policy" "security_audit_extra" {
  name = "${var.environment}-security-audit-extra"
  role = aws_iam_role.security_audit.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SecurityHubReadOnly"
        Effect = "Allow"
        Action = [
          "securityhub:Get*",
          "securityhub:List*",
          "securityhub:Describe*",
          "guardduty:Get*",
          "guardduty:List*",
          "cloudtrail:Get*",
          "cloudtrail:List*",
          "cloudtrail:Describe*",
          "cloudtrail:LookupEvents", # Search CloudTrail events
          "logs:FilterLogEvents",    # Search CloudWatch logs
          "logs:GetLogEvents",
          "config:Get*",
          "config:List*",
          "config:Describe*"
        ]
        Resource = "*"
      },
      {
        # Explicitly DENY any write/modify actions even if other policies allow them
        # DENY always wins in IAM - this is your safety net
        Sid    = "ExplicitDenyModify"
        Effect = "Deny"
        Action = [
          "iam:Create*",
          "iam:Delete*",
          "iam:Put*",
          "iam:Update*",
          "iam:Attach*",
          "iam:Detach*",
          "s3:Delete*",
          "ec2:Terminate*",
          "kms:Delete*",
          "kms:Disable*"
        ]
        Resource = "*"
      }
    ]
  })
}

# =============================================================================
# ROLE 2: Security Admin Role (security engineers - full security control)
# =============================================================================
resource "aws_iam_role" "security_admin" {
  name        = "${var.environment}-SecurityAdminRole"
  description = "Full access to security services for security engineers"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        AWS = "arn:aws:iam::${var.account_id}:root"
      }
      Action = "sts:AssumeRole"
      Condition = {
        Bool = {
          "aws:MultiFactorAuthPresent" = "true" # MFA required
        }
      }
    }]
  })

  max_session_duration = 3600 # 1 hour max for admin roles

  tags = {
    Name    = "${var.environment}-SecurityAdminRole"
    Purpose = "Security engineers full security access"
  }
}

resource "aws_iam_role_policy" "security_admin" {
  name = "${var.environment}-security-admin-policy"
  role = aws_iam_role.security_admin.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SecurityServicesFullAccess"
        Effect = "Allow"
        Action = [
          "securityhub:*",
          "guardduty:*",
          "inspector2:*",
          "macie2:*",
          "config:*",
          "cloudtrail:*",
          "wafv2:*",
          "shield:*"
        ]
        Resource = "*"
      },
      {
        # IAM read + limited write (can create roles but not attach AdministratorAccess)
        Sid    = "IAMLimitedAccess"
        Effect = "Allow"
        Action = [
          "iam:Get*",
          "iam:List*",
          "iam:CreateRole",
          "iam:DeleteRole",
          "iam:CreatePolicy",
          "iam:DeletePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PassRole"
        ]
        Resource = "*"
        Condition = {
          # PREVENT privilege escalation: cannot attach admin policies
          StringNotEquals = {
            "iam:PolicyARN" = [
              "arn:aws:iam::aws:policy/AdministratorAccess",
              "arn:aws:iam::aws:policy/IAMFullAccess"
            ]
          }
        }
      },
      {
        Sid    = "KMSAccess"
        Effect = "Allow"
        Action = [
          "kms:Create*",
          "kms:Describe*",
          "kms:Enable*",
          "kms:List*",
          "kms:Put*",
          "kms:Update*",
          "kms:Revoke*",
          "kms:Disable*",
          "kms:Get*",
          "kms:Delete*",
          "kms:TagResource",
          "kms:UntagResource"
        ]
        Resource = "*"
      }
    ]
  })
}

# =============================================================================
# ROLE 3: Application Server Role (EC2/ECS workloads)
# =============================================================================
# CONCEPT: EC2 instances and containers need IAM permissions too.
# Instead of putting credentials IN the application (terrible idea),
# you attach a role. AWS provides temporary credentials automatically.
# This is called "instance profile" for EC2.
resource "aws_iam_role" "app_server" {
  name        = "${var.environment}-AppServerRole"
  description = "Minimal permissions for application servers"

  # EC2 and ECS can assume this role (not humans)
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Service = [
          "ec2.amazonaws.com",
          "ecs-tasks.amazonaws.com"
        ]
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Name    = "${var.environment}-AppServerRole"
    Purpose = "Application workload identity"
  }
}

resource "aws_iam_role_policy" "app_server" {
  name = "${var.environment}-app-server-policy"
  role = aws_iam_role.app_server.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Read from Secrets Manager (to get DB passwords, API keys)
        # NEVER hardcode secrets in your application or environment variables
        Sid    = "SecretsManagerRead"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret"
        ]
        # SCOPE TO SPECIFIC SECRETS - not "*"
        Resource = "arn:aws:secretsmanager:${var.aws_region}:${var.account_id}:secret:${var.environment}/app/*"
      },
      {
        # KMS: only decrypt (not create/delete keys)
        Sid      = "KMSDecryptOnly"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = "*"
        Condition = {
          StringEquals = {
            # Only use keys tagged for this environment
            "kms:ResourceTag/Environment" = var.environment
          }
        }
      },
      {
        # SSM Parameter Store: read config (alternative to Secrets Manager for non-sensitive config)
        Sid      = "SSMParameterRead"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"]
        Resource = "arn:aws:ssm:${var.aws_region}:${var.account_id}:parameter/${var.environment}/app/*"
      },
      {
        # CloudWatch: send logs and metrics
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "cloudwatch:PutMetricData"
        ]
        Resource = "*"
      },
      {
        # EXPLICIT DENY: app servers should NEVER touch IAM or security configs
        Sid    = "DenySecurityModification"
        Effect = "Deny"
        Action = [
          "iam:*",
          "kms:Delete*",
          "kms:Disable*",
          "kms:Create*",
          "cloudtrail:Delete*",
          "cloudtrail:Stop*",
          "config:Delete*",
          "securityhub:Delete*"
        ]
        Resource = "*"
      }
    ]
  })
}

# Instance Profile: required to attach a role to an EC2 instance
resource "aws_iam_instance_profile" "app_server" {
  name = "${var.environment}-app-server-profile"
  role = aws_iam_role.app_server.name
}

# =============================================================================
# ROLE 4: Terraform Deploy Role (CI/CD pipeline uses this)
# =============================================================================
resource "aws_iam_role" "terraform_deploy" {
  name        = "${var.environment}-TerraformDeployRole"
  description = "Role for Terraform/CI-CD to deploy infrastructure"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        # GitHub Actions OIDC (passwordless auth from GitHub to AWS)
        Federated = "arn:aws:iam::${var.account_id}:oidc-provider/token.actions.githubusercontent.com"
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
        }
        StringLike = {
          # Only allow from your specific GitHub repo
          "token.actions.githubusercontent.com:sub" = "repo:saifullahmalik/terraform-cloud-security:*"
        }
      }
    }]
  })

  tags = {
    Name    = "${var.environment}-TerraformDeployRole"
    Purpose = "CI/CD infrastructure deployment"
  }
}

# =============================================================================
# IAM PASSWORD POLICY - Enforce strong passwords for IAM users
# =============================================================================
resource "aws_iam_account_password_policy" "strong" {
  minimum_password_length        = 16
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90    # Force rotation every 90 days
  password_reuse_prevention      = 12    # Can't reuse last 12 passwords
  hard_expiry                    = false # Don't lock out expired accounts (admin can reset)
}

# =============================================================================
# OUTPUTS
# =============================================================================
output "security_audit_role_arn" {
  value = aws_iam_role.security_audit.arn
}

output "security_admin_role_arn" {
  value = aws_iam_role.security_admin.arn
}

output "app_server_role_arn" {
  value = aws_iam_role.app_server.arn
}

output "app_server_instance_profile_name" {
  value = aws_iam_instance_profile.app_server.name
}
