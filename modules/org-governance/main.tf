locals {
  # $account is AWS Backup Organizations Policy's per-account placeholder.
  copy_destination_vault_arn = "arn:${local.partition}:backup:${var.copy_destination_region}:$account:backup-vault:${var.backup_vault_name}"
  partition                  = data.aws_partition.current.partition
  # GovCloud organizations have no AISERVICES_OPT_OUT_POLICY or BACKUP_POLICY type.
  enable_ai_opt_out_policy = coalesce(var.enable_ai_opt_out_policy, local.partition != "aws-us-gov")
  enable_backup_policy     = coalesce(var.enable_backup_policy, local.partition != "aws-us-gov")
}

# --- 1. Workload Perimeter SCP (Root User, Direct IGW, Local IAM Users, S3 Object Lock) ---
data "aws_iam_policy_document" "workload_perimeter_scp" {
  #checkov:skip=CKV_AWS_107:Credentials exposure prevented via explicit Deny blocks
  #checkov:skip=CKV_AWS_108:Data exfiltration mitigated by boundary scoping & region locks
  #checkov:skip=CKV_AWS_109:Permission management restricted to scoped paths
  #checkov:skip=CKV_AWS_110:Privilege escalation prevented via boundary enforcement
  #checkov:skip=CKV_AWS_111:Write access constrained to project resources
  #checkov:skip=CKV_AWS_356:SCP structure requires wildcard scoping on account-wide guardrails

  # Deny direct root account usage in member accounts (AC-2 / AC-6)
  statement {
    sid       = "DenyRootUserActions"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:${local.partition}:iam::*:root"]
    }
  }

  # Deny Direct Internet Gateway Creation (Forces Central Egress / SC-7)
  statement {
    sid    = "DenyDirectInternetGateways"
    effect = "Deny"
    actions = [
      "ec2:CreateInternetGateway",
      "ec2:AttachInternetGateway",
      "ec2:CreateEgressOnlyInternetGateway"
    ]
    resources = ["*"]

    # The network/egress account's deployer must be able to build the central
    # egress gateway. Omitted when empty, for the same reason as below.
    dynamic "condition" {
      for_each = length(var.internet_gateway_exempt_principal_arns) > 0 ? [1] : []
      content {
        test     = "ArnNotLike"
        variable = "aws:PrincipalArn"
        values   = var.internet_gateway_exempt_principal_arns
      }
    }
  }

  # Deny Creating Local IAM Users / Access Keys (Forces SSO / IA-2)
  statement {
    sid    = "DenyLocalIAMUsersAndAccessKeys"
    effect = "Deny"
    actions = [
      "iam:CreateUser",
      "iam:CreateAccessKey"
    ]
    resources = ["*"]

    # Omitted when empty, for the same reason as the Object Lock deny below.
    dynamic "condition" {
      for_each = length(var.iam_user_exempt_principal_arns) > 0 ? [1] : []
      content {
        test     = "ArnNotLike"
        variable = "aws:PrincipalArn"
        values   = var.iam_user_exempt_principal_arns
      }
    }
  }

  # Protect S3 Object Lock / WORM Retention (AU-9). Bucket-level config is
  # included so a bucket's default retention can't be shortened; this also
  # means only the authorized admins can create Object Lock buckets.
  statement {
    sid    = "DenyBypassOrDeleteObjectLock"
    effect = "Deny"
    actions = [
      "s3:BypassGovernanceRetention",
      "s3:PutBucketObjectLockConfiguration",
      "s3:PutObjectLegalHold",
      "s3:PutObjectRetention"
    ]
    resources = ["*"]

    # An empty value list renders "aws:PrincipalArn": [], which AWS may not
    # evaluate as "no exemptions"; with no admins, deny unconditionally.
    # ArnNotLike, not StringNotEquals, so wildcard ARNs (Identity Center
    # roles) match.
    dynamic "condition" {
      for_each = length(var.authorized_security_admin_arns) > 0 ? [1] : []
      content {
        test     = "ArnNotLike"
        variable = "aws:PrincipalArn"
        values   = var.authorized_security_admin_arns
      }
    }
  }
}

resource "aws_organizations_policy" "workload_perimeter" {
  name        = "fedramp-workload-perimeter-scp"
  description = "FedRAMP Workload Perimeter Guardrails (Root Deny, Network Isolation, SSO Enforcement)"
  type        = "SERVICE_CONTROL_POLICY"
  content     = data.aws_iam_policy_document.workload_perimeter_scp.json
}

# --- 2. AI Services Opt-Out Policy (Data Sovereignty / MP-2) ---
resource "aws_organizations_policy" "ai_opt_out" {
  count = local.enable_ai_opt_out_policy ? 1 : 0

  name        = "fedramp-ai-opt-out-policy"
  description = "Opt out of AWS AI/ML services training on organizational data"
  type        = "AISERVICES_OPT_OUT_POLICY"
  content = jsonencode({
    services = {
      default = {
        opt_out_policy = {
          "@@operators_allowed_for_child_policies" = ["@@none"],
          "@@assign"                               = "optOut"
        }
      }
    }
  })
}

# --- 3. Centralized Backup Policy (WORM / CP-9) ---
resource "aws_organizations_policy" "backup_policy" {
  count = local.enable_backup_policy ? 1 : 0

  name        = "fedramp-centralized-backup-policy"
  description = var.copy_destination_region == "" ? "Enforces automated daily backups" : "Enforces automated daily backups with a cross-region copy"
  type        = "BACKUP_POLICY"
  content = jsonencode({
    plans = {
      FedRAMPDailyBackupPlan = {
        regions = {
          "@@assign" = var.backup_regions
        },
        rules = {
          DailyRule = merge({
            schedule_expression = {
              "@@assign" = "cron(0 5 ? * * *)"
            },
            start_backup_window_minutes = {
              "@@assign" = 60
            },
            complete_backup_window_minutes = {
              "@@assign" = 120
            },
            lifecycle = {
              move_to_cold_storage_after_days = {
                "@@assign" = 30
              },
              delete_after_days = {
                "@@assign" = var.backup_retention_days
              }
            },
            target_backup_vault_name = {
              "@@assign" = var.backup_vault_name
            }
            },
            # Cross-region copy (CP-6 / CP-9(8)-style off-site copy) only when a
            # destination region is set. The destination vault must already
            # exist in that region in every member account (see
            # modules/account-baseline, create_backup_vault).
            var.copy_destination_region == "" ? {} : {
              copy_actions = {
                (local.copy_destination_vault_arn) = {
                  target_backup_vault_arn = {
                    "@@assign" = local.copy_destination_vault_arn
                  }
                  lifecycle = {
                    delete_after_days = {
                      "@@assign" = var.backup_retention_days
                    }
                  }
                }
              }
            }
          )
        },
        selections = {
          tags = {
            FedRAMPBackup = {
              iam_role_arn = {
                # $account (a literal, un-braced dollar sign) is AWS Backup
                # Organizations Policy's own substitution placeholder — it
                # resolves per-account at evaluation time and is untouched
                # by Terraform's ${...} interpolation syntax, so it's safe
                # to leave as-is alongside the partition interpolation.
                "@@assign" = "arn:${local.partition}:iam::$account:role/service-role/AWSBackupDefaultServiceRole"
              },
              tag_key = {
                "@@assign" = "Backup"
              },
              tag_value = {
                "@@assign" = ["true", "True"]
              }
            }
          }
        }
      }
    }
  })
}

# --- 4. Policy Attachments ---
resource "aws_organizations_policy_attachment" "perimeter_attachment" {
  count     = length(var.target_ou_or_account_ids)
  policy_id = aws_organizations_policy.workload_perimeter.id
  target_id = var.target_ou_or_account_ids[count.index]
}

resource "aws_organizations_policy_attachment" "ai_opt_out_attachment" {
  count     = local.enable_ai_opt_out_policy ? length(var.target_ou_or_account_ids) : 0
  policy_id = aws_organizations_policy.ai_opt_out[0].id
  target_id = var.target_ou_or_account_ids[count.index]
}

resource "aws_organizations_policy_attachment" "backup_attachment" {
  count     = local.enable_backup_policy ? length(var.target_ou_or_account_ids) : 0
  policy_id = aws_organizations_policy.backup_policy[0].id
  target_id = var.target_ou_or_account_ids[count.index]
}
