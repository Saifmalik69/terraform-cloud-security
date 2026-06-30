# Terraform Cloud Security — Multi-Cloud Secure Infrastructure

**Author:** Saifullah Malik | Lead Security Engineer | [Kaizen Hive](https://kaizenhive.com)  
**Certifications:** ISC2 CC · Google Cybersecurity · ISO 27001 Lead Auditor  

---

## What This Project Does

Production-grade Terraform code that deploys a **fully hardened, compliance-ready cloud infrastructure** across AWS, Azure, and GCP. Every resource is built following Zero Trust principles, CIS Benchmarks, and ISO 27001 controls.

This is real infrastructure-as-code — not theoretical. Run `terraform apply` and it builds a secure environment from scratch.

---

## Architecture Overview

```
terraform-cloud-security/
├── aws/                    ← Module 1: AWS Secure Infrastructure
│   ├── main.tf             # Root module - ties everything together
│   ├── variables.tf        # All configurable inputs
│   ├── outputs.tf          # Values exposed after apply
│   ├── terraform.tfvars    # Your environment values
│   ├── kms/                # Encryption keys (4 separate keys)
│   ├── vpc/                # 3-tier network (public/private/isolated)
│   ├── iam/                # Least-privilege roles (4 roles)
│   ├── logs/               # CloudTrail + CloudWatch + SNS alerts
│   └── security-hub/       # CSPM: Security Hub + GuardDuty + Config
├── azure/                  ← Module 2: Azure Secure Infrastructure (coming)
└── gcp/                    ← Module 3: GCP Secure Infrastructure (coming)
```

---

## AWS Module — What Gets Deployed

### 1. KMS Encryption Keys (`/kms`)
- 4 separate Customer Managed Keys (CMKs): CloudTrail · CloudWatch · S3 · Secrets Manager
- Automatic key rotation every 90 days
- Scoped key policies: each service only gets the permissions it needs
- 30-day deletion protection window

### 2. Secure VPC (`/vpc`)
**3-Tier Network Architecture:**

| Tier | Subnets | Internet Access | Put Here |
|------|---------|-----------------|----------|
| Public | 10.0.1.0/24, 10.0.2.0/24 | Full (via IGW) | Load balancers only |
| Private | 10.0.10.0/24, 10.0.11.0/24 | Outbound only (via NAT) | App servers, containers |
| Isolated | 10.0.20.0/24, 10.0.21.0/24 | None | Databases, caches |

**Additional controls:**
- VPC Endpoints for S3, DynamoDB, SSM, KMS, Secrets Manager (traffic never leaves AWS)
- S3 endpoint policy: blocks access to buckets outside this account (anti-exfiltration)
- VPC Flow Logs: all traffic logged, encrypted, retained 365 days
- Network ACLs on isolated subnets: deny all external traffic at subnet level
- Multi-AZ deployment: spread across 2 availability zones for high availability

### 3. IAM Least-Privilege Roles (`/iam`)

| Role | Who Uses It | Key Restrictions |
|------|-------------|-----------------|
| `SecurityAuditRole` | SOC analysts | Read-only, MFA required, IP-scoped, explicit deny on writes |
| `SecurityAdminRole` | Security engineers | Security services only, can't attach AdminAccess, 1hr sessions |
| `AppServerRole` | EC2/ECS workloads | Scoped to specific secrets/params, deny IAM/KMS admin actions |
| `TerraformDeployRole` | GitHub Actions (OIDC) | Repo-scoped, no hardcoded credentials |

- IAM Password Policy enforced: 16 chars, MFA, 90-day rotation, 12-password history

### 4. Audit Logging (`/logs`)
- **CloudTrail**: multi-region trail capturing ALL API events + S3 data events
- **Log integrity**: file validation enabled (detects if logs are tampered)
- **S3 Object Lock**: COMPLIANCE mode, 7-year retention (even root can't delete)
- **CloudWatch Alarms** for CIS Benchmark required alerts:
  - Root account usage → CRITICAL alert
  - Unauthorized API calls >10/5min → HIGH alert
  - IAM policy changes → HIGH alert
  - CloudTrail modification → CRITICAL alert
- All alerts route to SNS topic → email notification

### 5. CSPM: Security Hub + GuardDuty + Config (`/security-hub`)
- **Security Hub** with CIS Foundations Benchmark v1.4 + AWS FSBP enabled
- **GuardDuty** with S3 logs, EKS audit, and malware protection enabled
- **AWS Config** recording all resource changes with 7-year history
- **Config Rules**: EBS encryption · S3 public access · Root MFA · CloudTrail enabled · VPC Flow Logs

---

## Security Design Decisions

**Why separate KMS keys per service?**  
Blast radius reduction. If the S3 key is ever compromised, CloudTrail logs remain protected by a different key.

**Why 3-tier subnets instead of just public/private?**  
Databases in an "isolated" tier have zero routing to the internet — not even via NAT. An attacker who compromises an app server still can't reach the database directly.

**Why VPC endpoints?**  
Without them, traffic to S3/KMS goes out to the internet and back in. Endpoints keep it inside AWS's network, eliminating an entire class of network-based exfiltration.

**Why OIDC for Terraform instead of IAM access keys?**  
IAM access keys are static credentials that can be stolen. OIDC gives GitHub Actions short-lived tokens scoped to your specific repo — no credentials to leak.

---

## Compliance Coverage

| Framework | Controls Addressed |
|-----------|-------------------|
| CIS AWS Foundations Benchmark v1.4 | IAM, CloudTrail, KMS, VPC, Monitoring sections |
| ISO 27001 | A.9 (Access Control), A.10 (Cryptography), A.12 (Operations), A.13 (Network) |
| NIST CSF | PR.AC, PR.DS, PR.PT, DE.AE, DE.CM |
| GDPR Art. 32 | Encryption, access controls, audit logging |

---

## How to Use

### Prerequisites
- Terraform >= 1.5.0
- AWS CLI configured (`aws configure`)
- An AWS account (free tier works for testing)

### Deploy
```bash
cd aws/
terraform init      # Download providers
terraform plan      # Preview what will be created
terraform apply     # Build the infrastructure
```

### Destroy (when done testing)
```bash
terraform destroy   # Removes everything (except S3 Object Lock-protected logs)
```

---

## Author

**Saifullah Malik**  
Lead Auditor & Security Consultant at Kaizen Hive  
ISO 27001 Lead Auditor | HIPAA Compliance Auditor  
[LinkedIn](https://linkedin.com/in/saifullahmalik) · [Upwork](https://upwork.com) · [kaizenhive.com](https://kaizenhive.com)
