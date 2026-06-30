variable "environment" { type = string }
variable "vpc_cidr" { type = string }
variable "kms_key_arn" { type = string }
variable "aws_region" { type = string }
variable "single_nat_gateway" {
  type    = bool
  default = false
}
