variable "environment" {
  type    = string
  default = "fedramp"
}

variable "scope" {
  type        = string
  default     = "REGIONAL"
  description = "REGIONAL for ALB/API Gateway or CLOUDFRONT for edge distribution. CLOUDFRONT is commercial-partition only (us-east-1); AWS GovCloud (US) supports REGIONAL only."

  validation {
    condition     = contains(["REGIONAL", "CLOUDFRONT"], var.scope)
    error_message = "scope must be REGIONAL or CLOUDFRONT."
  }
}

variable "rate_limit_threshold" {
  type        = number
  default     = 2000
  description = "Maximum requests allowed from a single IP per 5-minute window"
}

variable "log_retention_days" {
  type        = number
  default     = 365
  description = "Retention period for WAF logs in days"
}

variable "enable_sqli_rule_set" {
  type        = bool
  default     = true
  description = "Add the AWS managed SQL injection rule group (AWSManagedRulesSQLiRuleSet, 200 WCU), which blocks requests that look like SQL injection (SI-10). Test it against your traffic before production; set false if your app has no SQL backend or you filter SQLi elsewhere."
}

variable "enable_windows_rule_set" {
  type        = bool
  default     = false
  description = "Add the AWS managed Windows rule group (AWSManagedRulesWindowsRuleSet, 200 WCU), which blocks Windows shell and PowerShell command injection and carries AWS's rules for IIS and ASP.NET CVEs (SC-7, SI-10). The CVE rules only count until you name them in windows_rule_set_block_rules. Off by default because it adds WCU and can block existing traffic; turn it on for web ACLs in front of Windows workloads. It is a stopgap until the hosts are patched, not a replacement for patching (SI-2). Ran in AWS GovCloud (US) in us-gov-west-1; not checked in us-gov-east-1 (see the module README)."
}

variable "windows_rule_set_block_rules" {
  type        = list(string)
  default     = []
  description = "Rules inside AWSManagedRulesWindowsRuleSet to switch from count to block. AWS ships new CVE rules in this group with the count action, so they block nothing until named here, e.g. [\"ASPNetDynamicCompilationRCE_URIPATH\", \"IISStaleQueryPointerAuthBypass\", \"IIS2Bleed_URIPATH\", \"IIS2Bleed_Range_HEADER\"] from version 2.8. Check what they count against your traffic first. Ignored unless enable_windows_rule_set is true."

  validation {
    condition     = length(setintersection(var.windows_rule_set_block_rules, lookup(var.rule_action_overrides, "AWSManagedRulesWindowsRuleSet", []))) == 0
    error_message = "A rule cannot be in both windows_rule_set_block_rules and rule_action_overrides[\"AWSManagedRulesWindowsRuleSet\"]."
  }
}

variable "windows_rule_set_version" {
  type        = string
  default     = null
  description = "Version of AWSManagedRulesWindowsRuleSet to pin, as named by `aws wafv2 list-available-managed-rule-group-versions`, e.g. \"Version_2.8\" (not \"2.8\"). null uses the version AWS currently sets as the default, which can be older than the newest static version. AWS expires old versions, so move the pin forward when it publishes a newer one. Ignored unless enable_windows_rule_set is true."

  validation {
    condition     = var.windows_rule_set_version == null || can(regex("^Version_[0-9]+\\.[0-9]+$", var.windows_rule_set_version))
    error_message = "windows_rule_set_version must be null or a version name like Version_2.8; list the names with `aws wafv2 list-available-managed-rule-group-versions`."
  }
}

variable "rule_action_overrides" {
  type        = map(list(string))
  default     = {}
  description = "Rules inside a managed rule group to switch from block to count, keyed by rule group name, e.g. { AWSManagedRulesCommonRuleSet = [\"SizeRestrictions_BODY\"] } for apps that take request bodies over 8 KB (uploads, large JSON). A counted rule still shows in metrics and logs but no longer blocks, so record each override as a deviation and cover the gap another way (SI-10)."

  validation {
    condition = alltrue([for g in keys(var.rule_action_overrides) : contains([
      "AWSManagedRulesCommonRuleSet",
      "AWSManagedRulesKnownBadInputsRuleSet",
      "AWSManagedRulesSQLiRuleSet",
      "AWSManagedRulesAmazonIpReputationList",
      "AWSManagedRulesWindowsRuleSet",
    ], g)])
    error_message = "rule_action_overrides keys must be rule groups this module deploys: AWSManagedRulesCommonRuleSet, AWSManagedRulesKnownBadInputsRuleSet, AWSManagedRulesSQLiRuleSet, AWSManagedRulesAmazonIpReputationList, AWSManagedRulesWindowsRuleSet."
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
