variable "dev_profile" {
  description = "AWS CLI profile for the dev account."
  type        = string
  default     = "govcloud-dev-admin"
}

variable "dev_account_id" {
  description = "Dev account ID. The provider refuses any other account."
  type        = string
}

variable "node_ami_name" {
  description = "Name of an Amazon Linux 2023 AMI several months old, so the patch baseline has approved patches to install."
  type        = string
  default     = "al2023-ami-2023.12.20260706.1-kernel-6.1-x86_64"
}
