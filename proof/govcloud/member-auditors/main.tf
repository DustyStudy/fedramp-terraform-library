# GovCloud live proof, dev account: the three detective modules that run in
# a member account, plus the fixtures they should report:
#
#   rds-access-auditor            audits RDS in this account (the DB is in
#                                 the member-network stack; none here)
#   trust-policy-auditor          should flag the OIDC fixture role and is
#                                 shown the cross-account fixture role
#   secret-access-burst-detector  reads a single-region trail's log group;
#                                 probe.py makes an actor role trip it
#
# It also creates ftlproof-stale-read, the member role the management
# stack's stale-account detector assumes. A capture queue subscribes to the
# three module topics so probe.py can show what each one sent. See README.md.

terraform {
  required_version = ">= 1.12"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = ">= 2.4.0"
    }
  }
}

locals {
  # The test org allows only this region (region-restriction SCP).
  region = "us-gov-west-1"
  name   = "ftlgov"
  tags   = { Purpose = "fedramp-terraform-library-govcloud-proof" }
}

provider "aws" {
  region              = local.region
  profile             = var.dev_profile
  use_fips_endpoint   = true
  allowed_account_ids = [var.dev_account_id]

  default_tags {
    tags = local.tags
  }
}

data "aws_partition" "current" {}

locals {
  partition = data.aws_partition.current.partition
  root_arn  = "arn:${local.partition}:iam::${var.dev_account_id}:root"
}

# --- Modules under test -------------------------------------------------------

module "rds_access_auditor" {
  source                          = "../../../modules/rds-access-auditor"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-rds-auditor"
  regions                         = [local.region]
  # New accounts sit at the 10-execution quota floor and reject any reservation.
  reserved_concurrent_executions = -1
}

module "trust_policy_auditor" {
  source                          = "../../../modules/trust-policy-auditor"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-tpa"
  regions                         = [local.region]
  reserved_concurrent_executions  = -1
}

module "burst_detector" {
  source                          = "../../../modules/secret-access-burst-detector"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-burst"
  cloudtrail_log_group_name       = aws_cloudwatch_log_group.trail.name
  # Rule left DISABLED: probe.py invokes the Lambda by hand.
  enabled                        = false
  denied_call_threshold          = 5
  reserved_concurrent_executions = -1
}
