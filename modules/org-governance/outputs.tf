output "workload_perimeter_policy_id" {
  description = "ID of the workload perimeter SCP"
  value       = aws_organizations_policy.workload_perimeter.id
}

output "ai_opt_out_policy_id" {
  description = "ID of the AI Opt-Out Policy, or null when the policy is not created (enable_ai_opt_out_policy false, or null in aws-us-gov)"
  value       = one(aws_organizations_policy.ai_opt_out[*].id)
}

output "backup_policy_id" {
  description = "ID of the Centralized Backup Policy, or null when the policy is not created (enable_backup_policy false, or null in aws-us-gov)"
  value       = one(aws_organizations_policy.backup_policy[*].id)
}
