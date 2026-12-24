# GovCloud live proof, member side. Deploys the per-account modules into the
# dev account of a low-cost TEST GovCloud organization for a few hours:
# account-baseline, iam-access-control, incident-notifications, ecr-hardened,
# ecs-fargate-hardened (cluster only), waf-hardened (REGIONAL),
# ssm-patching-hardened and config-conformance-pack (DAILY recording, a
# three-rule pack). A capture queue subscribes to both SNS topics these
# create, so probe.py can show delivery. The member-dataplane stack puts a
# load balancer, an image, a task and a node behind these. See README.md for
# the apply, probe and teardown.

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
data "aws_caller_identity" "current" {}

# The role running this apply, which must stay able to undo it.
data "aws_iam_session_context" "current" {
  arn = data.aws_caller_identity.current.arn
}

locals {
  partition = data.aws_partition.current.partition
}

# --- Account controls ---------------------------------------------------------

module "account_baseline" {
  source = "../../../modules/account-baseline"

  ebs_kms_key_deletion_window_in_days          = 7
  backup_vault_kms_key_deletion_window_in_days = 7
  backup_vault_name                            = "${local.name}-backup-vault"

  # Vault Lock stays off: a compliance-mode lock would make the vault
  # undeletable. The protection below exempts this run's own role by exact
  # ARN as well as the pattern, so destroy cannot be locked out.
  protect_backup_vault_recovery_points = true
  backup_vault_exempt_principal_arns = [
    data.aws_iam_session_context.current.issuer_arn,
    "arn:${local.partition}:iam::${var.dev_account_id}:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*",
  ]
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

  protected_bucket_arns = ["arn:${local.partition}:s3:::${module.config_conformance_pack.config_bucket_name}"]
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

# REGIONAL only in GovCloud. member-dataplane attaches it to a load balancer
# and sends it traffic; probe.py here reads the configuration back.
module "waf_hardened" {
  #checkov:skip=CKV_AWS_338: Fixture. One-day retention for a stack that lives a few hours.
  source                          = "../../../modules/waf-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  environment                     = local.name
  scope                           = "REGIONAL"
  log_retention_days              = 1
  rate_limit_threshold            = 100 # proof: low enough to trip on purpose

  # The four CVE rules only count unless they are named here.
  enable_windows_rule_set  = true
  windows_rule_set_version = "Version_2.9"
  windows_rule_set_block_rules = [
    "ASPNetDynamicCompilationRCE_URIPATH",
    "IISStaleQueryPointerAuthBypass",
    "IIS2Bleed_URIPATH",
    "IIS2Bleed_Range_HEADER",
  ]
}

# member-dataplane adds the node this patches; probe.py here reads the
# baseline, patch group and window back.
module "ssm_patching_hardened" {
  source                          = "../../../modules/ssm-patching-hardened"
  kms_key_deletion_window_in_days = 7 # proof: shortest window
  environment                     = local.name
  maintenance_window_cron         = "cron(0/15 * * * ? *)" # proof: every 15 minutes, not weekly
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
