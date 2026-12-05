output "lambda_function_arn" {
  description = "ARN of the detector Lambda function."
  value       = aws_lambda_function.detect.arn
}

output "sns_topic_arn" {
  description = "ARN of the SNS topic the failure alarms notify. Findings go to Security Hub."
  value       = aws_sns_topic.findings.arn
}
