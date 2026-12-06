output "trail_arn" {
  description = "ARN of the organization CloudTrail"
  value       = aws_cloudtrail.org.arn
}

output "log_bucket_name" {
  description = "S3 bucket storing CloudTrail logs (existing_bucket_name when set)"
  value       = local.create_bucket ? aws_s3_bucket.trail[0].id : var.existing_bucket_name
}

output "access_log_bucket_name" {
  description = "S3 bucket storing server access logs for the CloudTrail log bucket, or null when existing_bucket_name is set"
  value       = one(aws_s3_bucket.trail_access_log[*].id)
}

output "log_group_name" {
  description = "CloudWatch Logs group for real-time trail analysis, or null when enable_cloudwatch_logs is false"
  value       = one(aws_cloudwatch_log_group.trail[*].name)
}

output "kms_key_arn" {
  description = "KMS key used to encrypt trail logs (existing_kms_key_arn when set)"
  value       = local.kms_key_arn
}

output "sns_topic_arn" {
  description = "SNS topic CloudTrail notifies on log delivery, or null when enable_sns_notifications is false"
  value       = one(aws_sns_topic.cloudtrail_alerts[*].arn)
}
