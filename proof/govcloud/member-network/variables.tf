variable "dev_profile" {
  description = "AWS CLI profile for the dev account (AccountAdmin SSO role, exempt from the org's protected-action SCPs)."
  type        = string
  default     = "govcloud-dev-admin"
}

variable "dev_account_id" {
  description = "Dev account ID. The provider refuses any other account."
  type        = string
}

variable "rds_instance_class" {
  description = "Smallest class orderable for PostgreSQL 16.13 with gp3, Multi-AZ, Performance Insights and IAM auth in us-gov-west-1 (checked 2026-12-06 with describe-orderable-db-instance-options)."
  type        = string
  default     = "db.t4g.micro"
}
