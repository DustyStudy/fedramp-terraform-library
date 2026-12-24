# GovCloud live proof, organization side. Deploys the organization-level
# modules into a low-cost TEST GovCloud organization for a few hours:
#
#   management account: a second org trail (CloudWatch Logs and SNS on),
#     logging-monitoring and weak-tls-traffic-detector on its log group,
#     org-governance and org-scp-boundary attached to one NonProd OU, the
#     Identity Center auditor, the stale-account detector, the trust-policy
#     auditor with one role it should flag, and the GuardDuty and Security
#     Hub delegated-admin designations.
#   security account (aws.security): guardduty-org, security-hub-org with
#     config-conformance-pack's recorder behind it, and iam-password-policy.
#   dev account (aws.dev): one non-exempt probe role and one tagged KMS key,
#     so probe.py can show the two NonProd SCPs deny it.
#
# A capture queue in management and security subscribes to every SNS topic
# in that account so probe.py can show what each module sent. See README.md
# for the apply order (GuardDuty needs a targeted first apply), the probe
# and teardown.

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
  name   = "ftlproof"
  tags   = { Purpose = "fedramp-terraform-library-govcloud-proof" }
}

provider "aws" {
  region              = local.region
  profile             = var.management_profile
  use_fips_endpoint   = true
  allowed_account_ids = [var.management_account_id]

  default_tags {
    tags = local.tags
  }
}

provider "aws" {
  alias               = "security"
  region              = local.region
  profile             = var.security_profile
  use_fips_endpoint   = true
  allowed_account_ids = [var.security_account_id]

  default_tags {
    tags = local.tags
  }
}

# Dev (NonProd OU) holds only the non-exempt role probe.py uses to show the
# two NonProd SCPs deny it (probe.tf).
provider "aws" {
  alias               = "dev"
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

  # The same principals the org's root SCPs exempt: the Identity Center
  # AccountAdmin role (its path carries the region, hence the * before
  # AWSReservedSSO_) and the govcloud-org-deploy pipeline role. Without them the
  # two SCPs below would block the dev-account proof applies.
  exempt_principal_arns = [
    "arn:${local.partition}:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*",
    "arn:${local.partition}:iam::*:role/govcloud-org-deploy",
  ]
}

# --- Second organization trail and the modules that read its log group ------

module "org_cloudtrail" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/org-cloudtrail"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  organization_id                 = var.organization_id
  trail_name                      = "${local.name}-org-trail"

  enable_cloudwatch_logs   = true
  enable_sns_notifications = true
  log_retention_days       = 1     # shortest CloudWatch Logs accepts
  log_s3_data_events       = false # management events only
  s3_log_retention_days    = 366   # the module's minimum; the buckets are emptied at teardown
}

module "logging_monitoring" {
  source                          = "../../../modules/logging-monitoring"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  cloudtrail_log_group_name       = module.org_cloudtrail.log_group_name
}

module "weak_tls_traffic_detector" {
  source                          = "../../../modules/weak-tls-traffic-detector"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-weak-tls"
  cloudtrail_log_group_name       = module.org_cloudtrail.log_group_name

  # Left off (rule DISABLED): probe.py invokes it once by hand.
  enabled = false
}

# The detector imports its findings into this account's Security Hub, which
# is otherwise off here. No standards, so no control checks run.
resource "aws_securityhub_account" "management" {
  enable_default_standards = false
}

# --- Identity Center and account-activity auditors --------------------------

module "identity_center_access_auditor" {
  source                          = "../../../modules/identity-center-access-auditor"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-idc-auditor"
}

module "stale_account_detector" {
  source                          = "../../../modules/stale-account-detector"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-stale-accounts"

  # One day, so the org's real identities produce findings now.
  inactivity_days  = 1
  member_role_name = var.stale_member_role_name

  # Only the dev account has the member role (created by the member stack).
  excluded_account_ids = [var.security_account_id, var.log_archive_account_id]
}

# Only an account that can list the organization can tell which trusted
# accounts are outside it, so the cross-account check is proven here and not
# in member-auditors. The role it should flag is in probe.tf.
module "trust_policy_auditor" {
  source                          = "../../../modules/trust-policy-auditor"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  name_prefix                     = "${local.name}-tpa"
  regions                         = [local.region]
}

# --- Organization policies: NonProd OU only ---------------------------------
# aws-org-guardrails owns the root's SCPs and the root is at its quota.

module "org_governance" {
  source                   = "../../../modules/org-governance"
  target_ou_or_account_ids = [var.nonprod_ou_id]

  # GovCloud organizations have neither policy type.
  enable_ai_opt_out_policy = false
  enable_backup_policy     = false

  authorized_security_admin_arns         = local.exempt_principal_arns
  internet_gateway_exempt_principal_arns = local.exempt_principal_arns
  iam_user_exempt_principal_arns         = local.exempt_principal_arns
}

module "org_scp_boundary" {
  source                   = "../../../modules/org-scp-boundary"
  policy_name              = "${local.name}-authorization-boundary-scp"
  target_ou_or_account_ids = [var.nonprod_ou_id]
  exempt_principal_arns    = local.exempt_principal_arns
}
