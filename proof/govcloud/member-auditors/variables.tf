variable "dev_profile" {
  description = "AWS CLI profile for the dev account."
  type        = string
  default     = "govcloud-dev-admin"
}

variable "dev_account_id" {
  description = "Dev account ID, where everything in this stack is created."
  type        = string
}

variable "management_account_id" {
  description = "Organization management account ID. The stale-account detector there assumes ftlproof-stale-read."
  type        = string
}

variable "cross_account_fixture_id" {
  description = "Account the cross-account fixture role trusts with no sts:ExternalId condition (the test org's log_archive account)."
  type        = string
}

variable "stale_member_role_name" {
  description = "Name of the member role the management stack's stale-account detector assumes. Must match that stack's stale_member_role_name."
  type        = string
  default     = "ftlproof-stale-read"
}

variable "stale_detector_role_name" {
  description = "Name of the stale-account detector's Lambda role in management (its name_prefix ftlproof-stale-accounts plus -detector-role)."
  type        = string
  default     = "ftlproof-stale-accounts-detector-role"
}
