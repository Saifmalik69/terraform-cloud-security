# =============================================================================
# AWS SECURE INFRASTRUCTURE - MAIN ENTRY POINT
# =============================================================================
# This file ties all modules together.
# Think of it as the "index" of your infrastructure.
#
# WHAT THIS DEPLOYS:
#   1. A secure VPC with public/private/isolated subnets
#   2. KMS encryption keys for all services
#   3. IAM roles with least-privilege permissions
#   4. CloudTrail + VPC Flow Logs (audit logging)
#   5. AWS Security Hub (CSPM - posture management)
# =============================================================================

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # In a real project, store state remotely so your team can share it.
  # Uncomment this block and create an S3 bucket + DynamoDB table first.
  #
  # backend "s3" {
  #   bucket         = "kaizenhive-terraform-state"
  #   key            = "aws/production/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true                          # State file itself is encrypted
  #   dynamodb_table = "kaizenhive-terraform-locks"  # Prevents two people applying at once
  # }
}

# =============================================================================
# PROVIDER - Tells Terraform to talk to AWS
# =============================================================================
provider "aws" {
  region = var.aws_region

  # These default tags get applied to EVERY resource automatically.
  # Critical for cost tracking, auditing, and compliance.
  default_tags {
    tags = {
      Project     = "KaizenHive-CloudSecurity"
      Environment = var.environment
      ManagedBy   = "Terraform"
      Owner       = "Saifullah-Malik"
      CostCenter  = "Security-Engineering"
    }
  }
}

# =============================================================================
# MODULE CALLS - Each module is a folder with its own .tf files
# =============================================================================

# --- MODULE 1: KMS KEYS ---
# We create encryption keys FIRST because everything else depends on them.
# Rule: encrypt everything at rest, always.
module "kms" {
  source      = "./kms"
  environment = var.environment
  aws_region  = var.aws_region
}

# --- MODULE 2: VPC & NETWORKING ---
# Creates the secure network: subnets, routing, NAT, endpoints.
module "vpc" {
  source             = "./vpc"
  environment        = var.environment
  vpc_cidr           = var.vpc_cidr
  aws_region         = var.aws_region
  single_nat_gateway = var.single_nat_gateway
  kms_key_arn        = module.kms.cloudwatch_key_arn
}

# --- MODULE 3: IAM ROLES ---
# Least-privilege roles for all services.
module "iam" {
  source      = "./iam"
  environment = var.environment
  aws_region  = var.aws_region
  account_id  = data.aws_caller_identity.current.account_id
}

# --- MODULE 4: AUDIT LOGGING ---
# CloudTrail (API activity) + VPC Flow Logs (network traffic)
module "logs" {
  source         = "./logs"
  environment    = var.environment
  aws_region     = var.aws_region
  account_id     = data.aws_caller_identity.current.account_id
  kms_key_arn    = module.kms.cloudtrail_key_arn
  vpc_id         = module.vpc.vpc_id
  log_group_name = module.vpc.flow_log_group_name
}

# --- MODULE 5: SECURITY HUB (CSPM) ---
# Turns on AWS Security Hub with CIS Benchmark checks.
# This is what CSPM tools do - continuously check your posture.
module "security_hub" {
  source      = "./security-hub"
  environment = var.environment
  aws_region  = var.aws_region
}

# =============================================================================
# DATA SOURCES - Read existing AWS info (not creating anything here)
# =============================================================================

# Gets the current AWS Account ID - needed for IAM policies
data "aws_caller_identity" "current" {}

