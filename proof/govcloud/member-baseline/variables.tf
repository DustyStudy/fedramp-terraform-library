variable "dev_profile" {
  description = "AWS CLI profile for the dev account (AWSReservedSSO_AccountAdmin_*, exempt from the org's protected-action SCPs)."
  type        = string
  default     = "govcloud-dev-admin"
}

variable "dev_account_id" {
  description = "Dev account ID. The provider refuses any other account."
  type        = string
}
