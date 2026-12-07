variable "target_ou_or_account_ids" {
  description = "List of OUs or Account IDs to attach these policies to"
  type        = list(string)
  default     = []
}

variable "authorized_security_admin_arns" {
  description = "Principal ARNs allowed to manage S3 Object Lock settings. Wildcards are allowed (matched with ArnNotLike), e.g. arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*."
  type        = list(string)
  default     = []
}

variable "internet_gateway_exempt_principal_arns" {
  description = <<-EOT
    Principal ARNs exempt from the internet gateway deny, so the network/egress
    account can build the central egress gateway. Wildcards are allowed
    (matched with ArnNotLike). Empty (the default) denies everyone in the
    target OUs and accounts. Scope each ARN to the network account: a
    wildcard account ID exempts that role name in every target account.
  EOT
  type        = list(string)
  default     = []
}

variable "backup_retention_days" {
  description = <<-EOT
    Number of days to retain backups (and cross-region copies). FedRAMP assigns
    no CP-9 retention value: set this from your own contingency plan. AWS
    requires deletion at least 90 days after the day-30 cold-storage move.
  EOT
  type        = number
  default     = 365

  validation {
    condition     = var.backup_retention_days >= 120
    error_message = "backup_retention_days must be >= 120 (cold storage at day 30 + AWS's 90-day cold-storage minimum)."
  }
}

variable "backup_vault_name" {
  description = <<-EOT
    Name of the AWS Backup vault the policy writes to. The vault must exist in
    every member account and every region in backup_regions before backups
    run: deploy modules/account-baseline (create_backup_vault = true, the
    default) per account and region, or create it another way.
  EOT
  type        = string
  default     = "FedRAMPComplianceVault"
}

variable "copy_destination_region" {
  description = <<-EOT
    Optional region to copy every backup to (same vault name, same member
    account). Empty string disables cross-region copies. The destination vault
    must exist in that region in every member account.
  EOT
  type        = string
  default     = ""
}

variable "backup_regions" {
  description = <<-EOT
    Regions where the centralized backup plan runs (this does NOT copy backups
    between regions; use copy_destination_region for that). Defaults assume a
    standard AWS commercial deployment (us-east-1, us-west-2) — if
    deploying in AWS GovCloud, override with GovCloud region names
    (e.g. us-gov-west-1, us-gov-east-1) instead, since the two partitions
    don't share regions.
  EOT
  type        = list(string)
  default     = ["us-east-1", "us-west-2"]
}

variable "iam_user_exempt_principal_arns" {
  description = <<-EOT
    Principal ARNs exempt from the IAM user and access key deny, for example
    a pipeline role that must create a break-glass user. Wildcards are
    allowed (matched with ArnNotLike). Empty (the default) denies everyone
    in the target OUs and accounts. Each entry must be an IAM role or user
    ARN pattern with a role or user name, never a bare "*".
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for a in var.iam_user_exempt_principal_arns : can(regex("^arn:aws[a-z-]*:iam::(\\*|[0-9]{12}):(role|user)/[^*?]", a))])
    error_message = "iam_user_exempt_principal_arns entries must look like arn:<partition>:iam::<account or *>:role/<name...> (or user/), with a name that does not start with * or ?."
  }
}

variable "enable_ai_opt_out_policy" {
  description = <<-EOT
    Create and attach the AI services opt-out policy. null (the default)
    turns it on in every partition except aws-us-gov: AWS GovCloud
    organizations don't offer the AISERVICES_OPT_OUT_POLICY type. An
    explicit true or false always wins. Turning it off on an existing
    deployment deletes the policy.
  EOT
  type        = bool
  default     = null
}

variable "enable_backup_policy" {
  description = <<-EOT
    Create and attach the centralized AWS Backup policy. null (the default)
    turns it on in every partition except aws-us-gov: AWS GovCloud
    organizations don't offer the BACKUP_POLICY type. Set false where
    backups are managed per account. An explicit true or false always wins.
    Turning it off on an existing deployment deletes the policy.
  EOT
  type        = bool
  default     = null
}
