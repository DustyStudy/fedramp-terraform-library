variable "auto_enable_standards" {
  type        = bool
  default     = true
  description = "Automatically enable default security standards for new accounts joining the organization. Ignored (NONE) when organization_configuration_type is CENTRAL."
}

variable "enable_nist_800_53" {
  type        = bool
  default     = true
  description = "Subscribe this account to the NIST SP 800-53 Rev5 standard, the control catalog FedRAMP is built on."
}

variable "enable_finding_aggregator" {
  type        = bool
  default     = false
  description = "Make this region the Security Hub aggregation region, collecting findings from all regions. Set true in exactly one region of the delegated admin account."
}

variable "delegated_admin_account_id" {
  type        = string
  default     = null
  description = <<-EOT
    Account ID of the Security Hub delegated administrator. Pass
    aws_securityhub_organization_admin_account.<name>.id when the same root
    designates it: the organization configuration then waits for the
    designation, and the plan fails if this module's provider is not that
    account. Security Hub itself is still enabled first, which the
    designation needs to not collide with (designating an account enables
    Security Hub in it). null skips both.
  EOT
}

variable "enable_default_standards" {
  type        = bool
  default     = true
  description = <<-EOT
    Enable Security Hub's default standards (AWS Foundational Security Best
    Practices and CIS AWS Foundations) in this account. Set false, with
    enable_nist_800_53 = true, to subscribe NIST SP 800-53 Rev5 only. Set
    it before the first apply: the AWS provider replaces the Security Hub
    account resource when it changes, which disables and re-enables
    Security Hub in this account. To drop default standards from an
    existing deployment, unsubscribe them in Security Hub instead.
  EOT
}

variable "organization_configuration_type" {
  type        = string
  default     = null
  description = <<-EOT
    Security Hub organization configuration type: LOCAL (each account is
    configured on its own; new members are auto-enabled) or CENTRAL (the
    delegated administrator configures accounts with configuration
    policies, which this module does not create; auto-enable is then off).
    CENTRAL needs a finding aggregation region, and this module's provider
    must target that home region (enable_finding_aggregator = true here). null (the default) leaves the type to
    Security Hub, as before.
  EOT

  validation {
    condition     = var.organization_configuration_type == null ? true : contains(["LOCAL", "CENTRAL"], var.organization_configuration_type)
    error_message = "organization_configuration_type must be LOCAL, CENTRAL or null."
  }
}
