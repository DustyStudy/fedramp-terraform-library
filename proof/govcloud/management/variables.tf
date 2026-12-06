variable "management_profile" {
  description = "AWS CLI profile for the organization management account."
  type        = string
  default     = "govcloud-mgmt-admin"
}

variable "security_profile" {
  description = "AWS CLI profile for the security account (GuardDuty and Security Hub delegated administrator)."
  type        = string
  default     = "govcloud-security-admin"
}

variable "dev_profile" {
  description = "AWS CLI profile for the dev account in the NonProd OU. Used only for the SCP probe role."
  type        = string
  default     = "govcloud-dev-admin"
}

variable "management_account_id" {
  description = "Organization management account ID."
  type        = string
}

variable "security_account_id" {
  description = "Security account ID, made the GuardDuty and Security Hub delegated administrator."
  type        = string
}

variable "log_archive_account_id" {
  description = "Log archive account ID. The stale-account detector skips it."
  type        = string
}

variable "dev_account_id" {
  description = "Dev account ID, in the NonProd OU the two SCPs attach to."
  type        = string
}

variable "organization_id" {
  description = "Organization ID (o-...)."
  type        = string
}

variable "nonprod_ou_id" {
  description = "The only OU org-governance and org-scp-boundary attach to. Never the root: aws-org-guardrails owns the root's SCPs."
  type        = string

  validation {
    condition     = startswith(var.nonprod_ou_id, "ou-")
    error_message = "nonprod_ou_id must be an OU ID (ou-...), not the root or an account."
  }
}

variable "stale_member_role_name" {
  description = "Read-only role the stale-account detector assumes in dev. The GovCloud member stack creates it, trusting this stack's stale_account_detector_role_arn output."
  type        = string
  default     = "ftlproof-stale-read"
}
