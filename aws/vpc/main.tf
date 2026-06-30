# =============================================================================
# VPC MODULE - Virtual Private Cloud (Your isolated network in AWS)
# =============================================================================
#
# SECURITY CONCEPT - 3-Tier Subnet Architecture:
#
#   PUBLIC SUBNET  (10.0.1.0/24, 10.0.2.0/24)
#   └── Has a route to the Internet Gateway
#   └── ONLY put: Load balancers, NAT Gateway, Bastion host
#   └── NEVER put application servers or databases here
#
#   PRIVATE SUBNET (10.0.10.0/24, 10.0.11.0/24)
#   └── No direct internet access. Uses NAT Gateway to reach OUT.
#   └── Cannot be reached FROM the internet.
#   └── Put: Application servers, ECS containers, Lambda
#
#   ISOLATED SUBNET (10.0.20.0/24, 10.0.21.0/24)
#   └── NO internet access at all. Not even outbound.
#   └── Put: Databases (RDS), ElastiCache, internal services
#   └── Only reachable from private subnet
#
# This is defense in depth at the network layer.
# Even if an attacker compromises your app server (private subnet),
# they still can't directly reach your database (isolated subnet)
# without going through security groups.
#
# AVAILABILITY ZONES (AZ):
#   AWS has multiple data centers per region (AZs).
#   We spread subnets across 2 AZs so if one DC fails, you stay up.
# =============================================================================

# =============================================================================
# VPC - The container for all your network resources
# =============================================================================
resource "aws_vpc" "main" {
  cidr_block = var.vpc_cidr

  # These two settings enable DNS inside the VPC
  # Required for: private endpoints, ECS service discovery, RDS connections
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "${var.environment}-secure-vpc"
  }
}

# =============================================================================
# INTERNET GATEWAY - The door between your VPC and the internet
# =============================================================================
# Only public subnets route through this. Private/isolated subnets don't.
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "${var.environment}-igw"
  }
}

# =============================================================================
# PUBLIC SUBNETS (2 AZs for high availability)
# =============================================================================
resource "aws_subnet" "public" {
  count = 2 # Creates 2 subnets (one per AZ)

  vpc_id = aws_vpc.main.id
  # cidrsubnet() splits your VPC CIDR into smaller pieces:
  # cidrsubnet("10.0.0.0/16", 8, count.index+1)
  #   newbits=8 means add 8 bits → /24 subnets (256 IPs each)
  #   netnum = 1,2 → 10.0.1.0/24, 10.0.2.0/24
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 1)
  availability_zone = data.aws_availability_zones.available.names[count.index]

  # SECURITY DECISION: false = instances don't get public IPs automatically
  # This is the secure default. You manually assign Elastic IPs only when needed.
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.environment}-public-subnet-${count.index + 1}"
    Tier = "public"
  }
}

# =============================================================================
# PRIVATE SUBNETS (application tier)
# =============================================================================
resource "aws_subnet" "private" {
  count = 2

  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 10) # 10.0.10.x, 10.0.11.x
  availability_zone = data.aws_availability_zones.available.names[count.index]

  map_public_ip_on_launch = false # Never assign public IPs to private subnet resources

  tags = {
    Name = "${var.environment}-private-subnet-${count.index + 1}"
    Tier = "private"
  }
}

# =============================================================================
# ISOLATED SUBNETS (database tier - no internet at all)
# =============================================================================
resource "aws_subnet" "isolated" {
  count = 2

  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 8, count.index + 20) # 10.0.20.x, 10.0.21.x
  availability_zone = data.aws_availability_zones.available.names[count.index]

  map_public_ip_on_launch = false

  tags = {
    Name = "${var.environment}-isolated-subnet-${count.index + 1}"
    Tier = "isolated"
  }
}

# =============================================================================
# NAT GATEWAY - Lets private subnets reach the internet (outbound only)
# =============================================================================
# CONCEPT: Private subnet resources (app servers) need to download updates,
# call external APIs etc. NAT Gateway lets them do this WITHOUT being
# reachable from the internet. It's a one-way door.
#
# NAT needs an Elastic IP (fixed public IP address)
resource "aws_eip" "nat" {
  count  = var.single_nat_gateway ? 1 : 2 # 1 for dev, 2 for prod HA
  domain = "vpc"

  tags = {
    Name = "${var.environment}-nat-eip-${count.index + 1}"
  }
}

resource "aws_nat_gateway" "main" {
  count = var.single_nat_gateway ? 1 : 2

  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id # NAT Gateway lives in PUBLIC subnet

  tags = {
    Name = "${var.environment}-nat-gw-${count.index + 1}"
  }

  depends_on = [aws_internet_gateway.main]
}

# =============================================================================
# ROUTE TABLES - Define where traffic goes
# =============================================================================

# Public route table: sends all traffic (0.0.0.0/0) to Internet Gateway
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id

  route {
    cidr_block = "0.0.0.0/0"                  # All internet traffic
    gateway_id = aws_internet_gateway.main.id # Goes through Internet Gateway
  }

  tags = {
    Name = "${var.environment}-public-rt"
  }
}

# Associate public subnets with public route table
resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

# Private route tables: traffic goes through NAT Gateway (outbound only)
resource "aws_route_table" "private" {
  count  = var.single_nat_gateway ? 1 : 2
  vpc_id = aws_vpc.main.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.main[count.index].id # Through NAT, not IGW
  }

  tags = {
    Name = "${var.environment}-private-rt-${count.index + 1}"
  }
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[var.single_nat_gateway ? 0 : count.index].id
}

# Isolated route table: NO routes to internet at all
# Only has the default "local" route which allows VPC-internal traffic
resource "aws_route_table" "isolated" {
  vpc_id = aws_vpc.main.id
  # No routes added = no internet access. Only VPC-local traffic works.

  tags = {
    Name = "${var.environment}-isolated-rt"
  }
}

resource "aws_route_table_association" "isolated" {
  count          = 2
  subnet_id      = aws_subnet.isolated[count.index].id
  route_table_id = aws_route_table.isolated.id
}

# =============================================================================
# VPC ENDPOINTS - Private connections to AWS services WITHOUT internet
# =============================================================================
# SECURITY CONCEPT: Without endpoints, your EC2 instances talk to S3, KMS etc.
# by going OUT to the internet and back in. That's a security risk.
#
# VPC Endpoints create a PRIVATE path inside AWS's network.
# Traffic never leaves AWS. More secure + cheaper (no NAT Gateway costs).
#
# TWO TYPES:
# - Gateway Endpoints: S3, DynamoDB (free, routing-based)
# - Interface Endpoints: Everything else (ENI-based, small cost)
# =============================================================================

# S3 Gateway Endpoint (free)
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids = concat(
    aws_route_table.private[*].id,
    [aws_route_table.isolated.id]
  )

  # Endpoint policy: restrict which S3 buckets can be accessed
  # This prevents data exfiltration to attacker-controlled S3 buckets
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
      Resource  = "*"
      Condition = {
        StringEquals = {
          # Only allow access to buckets in THIS account
          "s3:ResourceAccount" = data.aws_caller_identity.current.account_id
        }
      }
    }]
  })

  tags = {
    Name = "${var.environment}-s3-endpoint"
  }
}

# DynamoDB Gateway Endpoint (free)
resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = aws_route_table.private[*].id

  tags = {
    Name = "${var.environment}-dynamodb-endpoint"
  }
}

# SSM Interface Endpoint (needed for Systems Manager / no-bastion access)
resource "aws_vpc_endpoint" "ssm" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.ssm"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true # Allows using standard ssm.amazonaws.com hostname

  tags = {
    Name = "${var.environment}-ssm-endpoint"
  }
}

# KMS Interface Endpoint (so KMS calls never leave AWS network)
resource "aws_vpc_endpoint" "kms" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.kms"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  tags = {
    Name = "${var.environment}-kms-endpoint"
  }
}

# Secrets Manager Interface Endpoint
resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  tags = {
    Name = "${var.environment}-secretsmanager-endpoint"
  }
}

# =============================================================================
# SECURITY GROUPS - Stateful firewalls at the resource level
# =============================================================================
# CONCEPT: Security Groups are stateful (return traffic is automatically allowed)
# NACLs (below) are stateless (you define rules for both directions)
# Use Security Groups as your primary control, NACLs as backup.

# Security Group for VPC Endpoints
# Only allows HTTPS (443) from within the VPC
resource "aws_security_group" "endpoints" {
  name        = "${var.environment}-vpc-endpoints-sg"
  description = "Security group for VPC Interface Endpoints - HTTPS only from VPC"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS from VPC CIDR only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr] # Only from inside the VPC
  }

  # No egress rules needed for endpoints - they're AWS-managed

  tags = {
    Name = "${var.environment}-endpoints-sg"
  }
}

# =============================================================================
# NETWORK ACLs - Subnet-level stateless firewall (extra defense layer)
# =============================================================================
# NACLs apply to the whole subnet. Security Groups apply per resource.
# Running both = defense in depth at network layer.

# NACL for isolated subnets: block all external traffic
resource "aws_network_acl" "isolated" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.isolated[*].id

  # Allow inbound from private subnets ONLY (app servers talking to DB)
  ingress {
    rule_no    = 100
    protocol   = "tcp"
    action     = "allow"
    cidr_block = cidrsubnet(var.vpc_cidr, 4, 0) # Private subnet range
    from_port  = 0
    to_port    = 65535
  }

  # Allow ephemeral ports inbound (needed for TCP response traffic)
  ingress {
    rule_no    = 200
    protocol   = "tcp"
    action     = "allow"
    cidr_block = cidrsubnet(var.vpc_cidr, 8, 10)
    from_port  = 1024
    to_port    = 65535
  }

  # Deny everything else inbound
  ingress {
    rule_no    = 32766
    protocol   = "-1"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }

  # Allow outbound to private subnets only
  egress {
    rule_no    = 100
    protocol   = "tcp"
    action     = "allow"
    cidr_block = cidrsubnet(var.vpc_cidr, 4, 0)
    from_port  = 0
    to_port    = 65535
  }

  # Deny everything else outbound (no internet for databases)
  egress {
    rule_no    = 32766
    protocol   = "-1"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }

  tags = {
    Name = "${var.environment}-isolated-nacl"
  }
}

# =============================================================================
# VPC FLOW LOGS - Log all network traffic (who talked to who, when)
# =============================================================================
# CONCEPT: Like Wireshark but for your whole VPC. Logs every connection:
# source IP, destination IP, port, protocol, bytes, accepted/rejected.
# Essential for: incident response, anomaly detection, compliance.

resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = "/aws/vpc/${var.environment}/flow-logs"
  retention_in_days = 365             # Keep 1 year for compliance (ISO 27001, PCI)
  kms_key_id        = var.kms_key_arn # Encrypted with our KMS key

  tags = {
    Name = "${var.environment}-vpc-flow-logs"
  }
}

resource "aws_iam_role" "flow_logs" {
  name = "${var.environment}-vpc-flow-logs-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  name = "${var.environment}-flow-logs-policy"
  role = aws_iam_role.flow_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogGroup",
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "*"
    }]
  })
}

resource "aws_flow_log" "main" {
  vpc_id          = aws_vpc.main.id
  traffic_type    = "ALL" # Log ACCEPT and REJECT traffic (not just rejected)
  iam_role_arn    = aws_iam_role.flow_logs.arn
  log_destination = aws_cloudwatch_log_group.flow_logs.arn

  tags = {
    Name = "${var.environment}-flow-log"
  }
}

# =============================================================================
# DATA SOURCES
# =============================================================================
data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

# =============================================================================
# OUTPUTS
# =============================================================================
output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.main.id
}

output "vpc_cidr" {
  description = "VPC CIDR block"
  value       = aws_vpc.main.cidr_block
}

output "public_subnet_ids" {
  description = "Public subnet IDs"
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private subnet IDs"
  value       = aws_subnet.private[*].id
}

output "isolated_subnet_ids" {
  description = "Isolated subnet IDs"
  value       = aws_subnet.isolated[*].id
}

output "flow_log_group_name" {
  description = "CloudWatch Log Group name for VPC Flow Logs"
  value       = aws_cloudwatch_log_group.flow_logs.name
}
