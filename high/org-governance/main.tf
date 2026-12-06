terraform {
  required_version = ">= 1.12"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
  }
}

variable "target_ou_or_account_ids" {
  description = "Target OU or Account IDs"
  type        = list(string)
  default     = []
}

variable "enable_ai_opt_out_policy" {
  description = "Create the AI services opt-out policy. null (default) means on, except in aws-us-gov, where GovCloud organizations lack the policy type."
  type        = bool
  default     = null
}

variable "enable_backup_policy" {
  description = "Create the AWS Backup policy. null (default) means on, except in aws-us-gov, where GovCloud organizations lack the policy type."
  type        = bool
  default     = null
}

data "aws_partition" "current" {}

module "org_governance" {
  source = "../../modules/org-governance"

  backup_retention_days    = 1095
  target_ou_or_account_ids = var.target_ou_or_account_ids
  enable_ai_opt_out_policy = var.enable_ai_opt_out_policy
  enable_backup_policy     = var.enable_backup_policy
  backup_regions           = data.aws_partition.current.partition == "aws-us-gov" ? ["us-gov-west-1", "us-gov-east-1"] : ["us-east-1", "us-west-2"]
}

provider "aws" {
  use_fips_endpoint = var.use_fips_endpoint
}

variable "use_fips_endpoint" {
  description = <<-EOT
    Send all AWS API calls to FIPS 140 validated endpoints (default true).
    FedRAMP CMU-CSO-UVM: validated crypto is a MUST for Class D and a SHOULD
    for Class C. Every service this library calls has FIPS endpoints in the
    US commercial regions and GovCloud (https://aws.amazon.com/compliance/fips/).
    Set false only for a region without them.
  EOT
  type        = bool
  default     = true
}
