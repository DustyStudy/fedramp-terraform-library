# Security account as the GuardDuty and
# Security Hub delegated administrator, plus its IAM password policy.

# --- GuardDuty ----------------------------------------------------------------

# Designating an account can turn GuardDuty on in it, and the module's
# detector would then fail as already existing. So the detector comes
# first, the designation waits for it, and the module's organization
# configuration waits for the designation through delegated_admin_account_id.
# One plain apply orders all three (the first live apply, before that input
# existed, needed a targeted step; see README.md).
resource "aws_guardduty_organization_admin_account" "security" {
  admin_account_id = var.security_account_id

  depends_on = [module.guardduty_org.detector_id]
}

module "guardduty_org" {
  #checkov:skip=CKV2_AWS_3: Fixture. Member auto-enable is off on purpose in the test organization.
  source                          = "../../../modules/guardduty-org"
  providers                       = { aws = aws.security }
  kms_key_deletion_window_in_days = 7 # proof: shortest window

  # Foundational detection only (30-day trial). Every paid protection is
  # listed as disabled, because GuardDuty turns some on by itself.
  protection_features = []
  additional_features = []
  disabled_features = [
    "S3_DATA_EVENTS",
    "EKS_AUDIT_LOGS",
    "EBS_MALWARE_PROTECTION",
    "RDS_LOGIN_EVENTS",
    "LAMBDA_NETWORK_LOGS",
    "RUNTIME_MONITORING",
  ]

  # No detectors in dev or log_archive.
  auto_enable                      = false
  auto_enable_organization_members = "NONE"

  enable_findings_notifications = true
  delegated_admin_account_id    = aws_guardduty_organization_admin_account.security.id
}

# --- Security Hub -------------------------------------------------------------

# Designating an account turns Security Hub on in it, so the module enables
# it first and the designation follows; the module's organization
# configuration waits for the designation through delegated_admin_account_id.
resource "aws_securityhub_organization_admin_account" "security" {
  admin_account_id = var.security_account_id

  depends_on = [module.security_hub_org.security_hub_account_id, aws_securityhub_account.management]
}

# Security Hub's controls read AWS Config. Without a recorder the standard
# never becomes READY, which is what the first run (2026-12-06) recorded.
module "security_config" {
  source                          = "../../../modules/config-conformance-pack"
  providers                       = { aws = aws.security }
  kms_key_deletion_window_in_days = 7  # proof: shortest window
  retention_days                  = 91 # the module's minimum; the buckets are emptied at teardown
  # No conformance pack: member-baseline proves one.
}

module "security_hub_org" {
  source    = "../../../modules/security-hub-org"
  providers = { aws = aws.security }

  depends_on = [module.security_config]

  # NIST SP 800-53 Rev5 only, configured per account.
  enable_default_standards        = false
  auto_enable_standards           = false
  enable_nist_800_53              = true
  enable_finding_aggregator       = false
  organization_configuration_type = "LOCAL"
  delegated_admin_account_id      = aws_securityhub_organization_admin_account.security.id
}

# --- IAM password policy ------------------------------------------------------

# The security account had none on 2026-12-06 (NoSuchEntity), so destroy
# returns it to its starting state.
module "iam_password_policy" {
  source    = "../../../modules/iam-password-policy"
  providers = { aws = aws.security }
}
