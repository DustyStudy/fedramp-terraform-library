variable "finding_publishing_frequency" {
  type        = string
  default     = "FIFTEEN_MINUTES"
  description = "How often GuardDuty publishes findings to CloudWatch Events."

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.finding_publishing_frequency)
    error_message = "finding_publishing_frequency must be one of FIFTEEN_MINUTES, ONE_HOUR, SIX_HOURS."
  }
}

variable "auto_enable" {
  type        = bool
  default     = true
  description = <<-EOT
    Deprecated: AWS provider v6 removed the auto_enable argument. Use
    auto_enable_organization_members instead. Kept so existing callers
    still plan; false must be paired with auto_enable_organization_members
    = "NONE".
  EOT
}

variable "auto_enable_organization_members" {
  type        = string
  default     = "NEW"
  description = "GuardDuty auto-enablement for member accounts: NEW (accounts that join later; matches the old auto_enable = true behavior), ALL (existing members too), or NONE."

  validation {
    condition     = contains(["ALL", "NEW", "NONE"], var.auto_enable_organization_members)
    error_message = "auto_enable_organization_members must be ALL, NEW, or NONE."
  }
}

variable "additional_features" {
  type        = set(string)
  default     = ["RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS"]
  description = <<-EOT
    GuardDuty protections to turn on besides S3, EKS audit logs and EBS
    malware scanning: RDS_LOGIN_EVENTS (anomalous Aurora/RDS logins) and
    LAMBDA_NETWORK_LOGS (Lambda network activity). Each adds GuardDuty
    charges. To leave them off, set [] before the first apply: removing a
    feature later only drops it from Terraform state, it does not turn the
    protection off (do that in GuardDuty). A few commercial regions lack
    some protections (RDS Protection isn't in ap-east-2, for example); see
    the GuardDuty regions page and drop those features there. Runtime
    Monitoring is not offered here because it also needs its security agent
    managed.
  EOT

  validation {
    condition     = alltrue([for f in var.additional_features : contains(["RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS"], f)])
    error_message = "additional_features may contain only RDS_LOGIN_EVENTS and LAMBDA_NETWORK_LOGS."
  }
}

variable "auto_enable_organization_features" {
  type        = string
  default     = null
  description = <<-EOT
    Which member accounts get each protection (S3, EKS audit logs, EBS
    malware scanning and additional_features): ALL, NEW or NONE. null (the
    default) follows auto_enable_organization_members. Before this variable
    existed the module always used NEW, so with members set to ALL existing
    accounts got a detector but no protections; set "NEW" to keep that.
  EOT

  validation {
    condition     = var.auto_enable_organization_features == null ? true : contains(["ALL", "NEW", "NONE"], var.auto_enable_organization_features)
    error_message = "auto_enable_organization_features must be ALL, NEW, NONE or null."
  }
}

variable "protection_features" {
  type        = set(string)
  default     = ["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION"]
  description = <<-EOT
    Paid GuardDuty protections to turn on, for this account and (per
    auto_enable_organization_features) member accounts: S3_DATA_EVENTS (S3
    Protection), EKS_AUDIT_LOGS (EKS audit log monitoring) and
    EBS_MALWARE_PROTECTION (EBS malware scanning). The default turns all
    three on, as before. Removing one later only drops it from Terraform
    state; to turn it off, list it in disabled_features.
  EOT

  validation {
    condition     = alltrue([for f in var.protection_features : contains(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION"], f)])
    error_message = "protection_features may contain only S3_DATA_EVENTS, EKS_AUDIT_LOGS and EBS_MALWARE_PROTECTION (see additional_features for RDS and Lambda)."
  }
}

variable "disabled_features" {
  type        = set(string)
  default     = []
  description = <<-EOT
    GuardDuty protections to turn off explicitly: status DISABLED on this
    detector and auto-enable NONE for member accounts. GuardDuty turns some
    protections on by itself for a new detector, so a low-cost org lists
    every paid protection it does not want here, for example all of
    S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION, RDS_LOGIN_EVENTS,
    LAMBDA_NETWORK_LOGS and RUNTIME_MONITORING (with protection_features
    and additional_features set to []). Must not overlap the enabled
    features. Drop any feature the region rejects.
  EOT

  validation {
    condition     = alltrue([for f in var.disabled_features : contains(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING"], f)])
    error_message = "disabled_features may contain only S3_DATA_EVENTS, EKS_AUDIT_LOGS, EBS_MALWARE_PROTECTION, RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS and RUNTIME_MONITORING."
  }
}

variable "enable_findings_notifications" {
  type        = bool
  default     = true
  description = <<-EOT
    Create the Medium+ findings path: an EventBridge rule, an SNS topic and
    the customer-managed KMS key that encrypts it (the key bills monthly).
    Set false when findings are read in GuardDuty or Security Hub only.
    Turning it off on an existing deployment deletes them; the key goes
    into its deletion window.
  EOT
}

variable "delegated_admin_account_id" {
  type        = string
  default     = null
  description = <<-EOT
    Account ID of the GuardDuty delegated administrator. Pass
    aws_guardduty_organization_admin_account.<name>.id when the same root
    designates it: the organization configuration then waits for the
    designation, and the plan fails if this module's provider is not that
    account. The detector is still created first, which the designation
    needs to not collide with (designating an account creates a detector
    in it). null skips both.
  EOT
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
