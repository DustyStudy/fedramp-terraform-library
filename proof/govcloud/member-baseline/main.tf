# GovCloud live proof, member side. Deploys the per-account modules into the
# dev account of a low-cost TEST GovCloud organization for a few hours:
# account-baseline, iam-access-control, incident-notifications, ecr-hardened,
# ecs-fargate-hardened (cluster only), waf-hardened (REGIONAL, unattached),
# ssm-patching-hardened and config-conformance-pack (DAILY recording, a
# three-rule pack). A capture queue subscribes to both SNS topics these
# create, so probe.py can show delivery. See README.md for the apply, probe
# and teardown.

terraform {
  required_version = ">= 1.12"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0, < 7.0"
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

# --- Account controls ---------------------------------------------------------

module "account_baseline" {
  source = "../../../modules/account-baseline"

  ebs_kms_key_deletion_window_in_days          = 7
  backup_vault_kms_key_deletion_window_in_days = 7
  backup_vault_name                            = "${local.name}-backup-vault"
  # Vault Lock and recovery-point protection stay off: a compliance-mode
  # lock would make the vault undeletable.
}

module "iam_access_control" {
  source                          = "../../../modules/iam-access-control"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  # Account external-access analyzer only; the org one lives in security.
  # The unused-access analyzer bills per analyzed role and user per month,
  # so it is opted out (the live plan proves the moved block plus the destroy).
  analyzer_type                 = "ACCOUNT"
  enable_unused_access_analyzer = false
  root_usage_alert_topic_name   = "${local.name}-root-usage-alerts"
}

module "incident_notifications" {
  source                          = "../../../modules/incident-notifications"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
}

# --- Container platform -------------------------------------------------------

module "ecr_hardened" {
  source                          = "../../../modules/ecr-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  repository_name                 = "${local.name}-ecr"
}

module "ecs_fargate_hardened" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/ecs-fargate-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  cluster_name                    = "${local.name}-cluster"
  log_retention_days              = 1 # shortest CloudWatch Logs accepts
}

# --- Edge and patching --------------------------------------------------------

# REGIONAL only in GovCloud. Not attached to anything: the org's cost guard
# denies load balancers, so probe.py reads the configuration back.
module "waf_hardened" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/waf-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  environment                     = local.name
  scope                           = "REGIONAL"
  log_retention_days              = 1
}

# No instances: probe.py reads the baseline, patch group and window back.
module "ssm_patching_hardened" {
  source                          = "../../../modules/ssm-patching-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  environment                     = local.name
}

# --- Config -------------------------------------------------------------------

module "config_conformance_pack" {
  source                          = "../../../modules/config-conformance-pack"
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  conformance_pack_name = "${local.name}-baseline-pack"
  retention_days        = 91 # the module's minimum; the buckets are emptied at teardown
  recording_frequency   = "DAILY"
  # Exclusions make the recorder record global types too, which is fine in
  # a one-region account.
  excluded_resource_types = ["AWS::Config::ResourceCompliance"]

  # Three periodic managed rules that check account-baseline's settings,
  # instead of the full FedRAMP sample pack (cost).
  conformance_pack_template_body = <<-YAML
    Resources:
      S3AccountLevelPublicAccessBlocks:
        Type: AWS::Config::ConfigRule
        Properties:
          ConfigRuleName: s3-account-level-public-access-blocks-periodic
          Source:
            Owner: AWS
            SourceIdentifier: S3_ACCOUNT_LEVEL_PUBLIC_ACCESS_BLOCKS_PERIODIC
          MaximumExecutionFrequency: TwentyFour_Hours
      EbsEncryptionByDefault:
        Type: AWS::Config::ConfigRule
        Properties:
          ConfigRuleName: ec2-ebs-encryption-by-default
          Source:
            Owner: AWS
            SourceIdentifier: EC2_EBS_ENCRYPTION_BY_DEFAULT
          MaximumExecutionFrequency: TwentyFour_Hours
      IamRootAccessKeyCheck:
        Type: AWS::Config::ConfigRule
        Properties:
          ConfigRuleName: iam-root-access-key-check
          Source:
            Owner: AWS
            SourceIdentifier: IAM_ROOT_ACCESS_KEY_CHECK
          MaximumExecutionFrequency: TwentyFour_Hours
  YAML

  # The rules should first evaluate after the settings they check exist.
  depends_on = [module.account_baseline]
}
