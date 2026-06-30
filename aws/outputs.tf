output "vpc_id" {
  description = "The secure VPC ID"
  value       = module.vpc.vpc_id
}

output "private_subnet_ids" {
  description = "Private subnet IDs"
  value       = module.vpc.private_subnet_ids
}

output "app_server_instance_profile" {
  description = "Instance profile name"
  value       = module.iam.app_server_instance_profile_name
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = module.security_hub.guardduty_detector_id
}

output "cloudtrail_bucket" {
  description = "CloudTrail S3 bucket"
  value       = module.logs.cloudtrail_bucket_name
}
