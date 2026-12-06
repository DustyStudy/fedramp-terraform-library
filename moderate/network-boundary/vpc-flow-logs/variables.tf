variable "vpc_id" {
  type        = string
  description = "ID of an existing VPC to enable Flow Logs for."

  validation {
    condition     = can(regex("^vpc-([0-9a-f]{8}|[0-9a-f]{17})$", var.vpc_id))
    error_message = "vpc_id must be a VPC ID: vpc- followed by 8 or 17 lowercase hex characters."
  }
}

variable "log_retention_days" {
  type        = number
  default     = 365
  description = "S3 lifecycle retention in days for flow log records."
}
