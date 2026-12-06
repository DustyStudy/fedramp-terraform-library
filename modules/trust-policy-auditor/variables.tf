variable "name_prefix" {
  type        = string
  description = "Prefix used for naming all resources created by this module."
  default     = "trust-policy-auditor"
}

variable "notification_email" {
  type        = string
  description = "Optional email address to subscribe to the SNS topic. Leave empty to skip."
  default     = ""
}

variable "schedule_expression" {
  type        = string
  description = "EventBridge schedule expression controlling how often the audit runs."
  default     = "rate(1 day)"
}

variable "regions" {
  type        = list(string)
  description = "Regions to audit Lambda function policies and RAM shares in. Empty means the region the module is deployed in. IAM roles are global and always audited."
  default     = []

  validation {
    condition     = alltrue([for r in var.regions : can(regex("^[a-z]{2}(-gov)?-[a-z]+-[0-9]$", r))])
    error_message = "Each region must look like us-east-1 or us-gov-west-1."
  }
}

variable "member_role_name" {
  type        = string
  description = <<-EOT
    Name of a read-only role to assume in every other active account of
    the organization. Empty scans only the account the module is deployed
    in. The role must trust this module's Lambda role (output
    lambda_role_arn) and allow the actions in output
    member_role_policy_json.
  EOT
  default     = ""

  validation {
    condition     = can(regex("^[a-zA-Z0-9_+=,.@-]{0,64}$", var.member_role_name))
    error_message = "member_role_name must be a role name (not an ARN), up to 64 characters."
  }
}

variable "trusted_account_ids" {
  type        = list(string)
  description = "Accounts outside the organization to treat as trusted, such as a vendor you've reviewed. Their roles aren't reported for a missing sts:ExternalId, and their Lambda and RAM access isn't reported; trust in them is still reported when it has no network condition, names the whole account, or is unused."
  default     = []

  validation {
    condition     = alltrue([for a in var.trusted_account_ids : can(regex("^[0-9]{12}$", a))])
    error_message = "Each trusted account ID must be 12 digits."
  }
}

variable "unused_role_days" {
  type        = number
  description = "Days without use after which a role trusting an account outside the organization is reported."
  default     = 90

  validation {
    # IAM keeps role last-used data for 400 days.
    condition     = var.unused_role_days >= 1 && var.unused_role_days <= 400 && floor(var.unused_role_days) == var.unused_role_days
    error_message = "unused_role_days must be a whole number from 1 to 400 (IAM tracks role use for 400 days)."
  }
}

variable "code_signing_config_arn" {
  type        = string
  description = "Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip."
  default     = null
}

variable "use_fips_endpoint" {
  type        = bool
  description = <<-EOT
    Make the Lambda's AWS SDK calls through FIPS 140 validated endpoints
    (sets AWS_USE_FIPS_ENDPOINT). Default true, matching the provider
    setting in this library's root configurations.
  EOT
  default     = true
}

variable "reserved_concurrent_executions" {
  type        = number
  description = <<-EOT
    Concurrency reserved for the Lambda. Set -1 to reserve none: accounts at
    the 10-execution quota floor (new and sandbox accounts) reject any
    reservation. 0 is rejected because it throttles every run.
  EOT
  default     = 2

  validation {
    condition     = var.reserved_concurrent_executions == -1 || var.reserved_concurrent_executions >= 1
    error_message = "reserved_concurrent_executions must be -1 (unreserved) or at least 1; 0 would throttle every run."
  }
}

variable "kms_key_deletion_window_in_days" {
  description = "Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates."
  type        = number
  default     = 30
  validation {
    condition     = var.kms_key_deletion_window_in_days >= 7 && var.kms_key_deletion_window_in_days <= 30 && floor(var.kms_key_deletion_window_in_days) == var.kms_key_deletion_window_in_days
    error_message = "kms_key_deletion_window_in_days must be a whole number between 7 and 30."
  }
}
