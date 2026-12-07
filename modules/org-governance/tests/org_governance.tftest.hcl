# Plan-only tests. Dummy credentials plus overridden identity data keep the
# real AWS provider from calling AWS.

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

override_data {
  target = data.aws_partition.current
  values = {
    partition = "aws-us-gov"
  }
}

variables {
  target_ou_or_account_ids       = ["ou-abcd-11111111", "123456789012"]
  authorized_security_admin_arns = ["arn:aws-us-gov:iam::123456789012:role/SecurityAdmin"]
  backup_regions                 = ["us-gov-west-1", "us-gov-east-1"]
  # Forced on so the policy-content runs can render both policies under the
  # aws-us-gov override; the default (null) turns them off there.
  enable_ai_opt_out_policy = true
  enable_backup_policy     = true
}

run "perimeter_scp_denies" {
  command = plan

  assert {
    condition     = alltrue([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s.Effect == "Deny"])
    error_message = "Every perimeter SCP statement must be a Deny."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyRootUserActions"]).Condition.StringLike["aws:PrincipalArn"] == "arn:aws-us-gov:iam::*:root"
    error_message = "The root deny must match root in the current partition (AC-6(2))."
  }

  assert {
    condition = toset(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyDirectInternetGateways"]).Action) == toset([
      "ec2:CreateInternetGateway", "ec2:AttachInternetGateway", "ec2:CreateEgressOnlyInternetGateway",
    ])
    error_message = "The SCP must deny creating and attaching internet gateways (SC-7)."
  }

  assert {
    condition     = !can(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyDirectInternetGateways"]).Condition)
    error_message = "With no exempt principals, the internet gateway deny must have no condition (SC-7)."
  }

  assert {
    condition     = toset(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyLocalIAMUsersAndAccessKeys"]).Action) == toset(["iam:CreateUser", "iam:CreateAccessKey"])
    error_message = "The SCP must deny IAM users and access keys (IA-2, IA-5)."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyRootUserActions"]).Action == "*" && alltrue([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s.Resource == "*"])
    error_message = "The root deny must cover every action, and every statement every resource."
  }

  assert {
    condition     = toset(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyBypassOrDeleteObjectLock"]).Action) == toset(["s3:BypassGovernanceRetention", "s3:PutBucketObjectLockConfiguration", "s3:PutObjectLegalHold", "s3:PutObjectRetention"])
    error_message = "The SCP must deny bypassing governance retention and changing holds and retention (AU-9)."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyBypassOrDeleteObjectLock"]).Condition.ArnNotLike["aws:PrincipalArn"] == "arn:aws-us-gov:iam::123456789012:role/SecurityAdmin"
    error_message = "Only the authorized security admins may change Object Lock settings (AU-9)."
  }
}

run "policy_types_and_attachments" {
  command = plan

  assert {
    condition     = aws_organizations_policy.workload_perimeter.type == "SERVICE_CONTROL_POLICY" && aws_organizations_policy.ai_opt_out[0].type == "AISERVICES_OPT_OUT_POLICY" && aws_organizations_policy.backup_policy[0].type == "BACKUP_POLICY"
    error_message = "Each policy must have the right Organizations policy type."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.perimeter_attachment) == 2 && length(aws_organizations_policy_attachment.ai_opt_out_attachment) == 2 && length(aws_organizations_policy_attachment.backup_attachment) == 2
    error_message = "Each policy must attach once per OU or account in target_ou_or_account_ids."
  }

  assert {
    condition = alltrue([
      for a in [aws_organizations_policy_attachment.perimeter_attachment, aws_organizations_policy_attachment.ai_opt_out_attachment, aws_organizations_policy_attachment.backup_attachment] :
      [for x in a : x.target_id] == ["ou-abcd-11111111", "123456789012"]
    ])
    error_message = "Each policy must attach to exactly the given targets."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.ai_opt_out[0].content).services.default.opt_out_policy["@@assign"] == "optOut" && jsondecode(aws_organizations_policy.ai_opt_out[0].content).services.default.opt_out_policy["@@operators_allowed_for_child_policies"] == ["@@none"]
    error_message = "AI services must be opted out, and child policies must not be able to opt back in."
  }
}

run "backup_policy_without_copy" {
  command = plan

  assert {
    condition     = jsondecode(aws_organizations_policy.backup_policy[0].content).plans.FedRAMPDailyBackupPlan.regions["@@assign"] == ["us-gov-west-1", "us-gov-east-1"]
    error_message = "The backup plan must run in backup_regions."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.backup_policy[0].content).plans.FedRAMPDailyBackupPlan.rules.DailyRule.lifecycle.delete_after_days["@@assign"] == 365
    error_message = "Backups must be kept backup_retention_days (default 365) (CP-9)."
  }

  assert {
    condition     = !can(jsondecode(aws_organizations_policy.backup_policy[0].content).plans.FedRAMPDailyBackupPlan.rules.DailyRule.copy_actions)
    error_message = "No copy action may be added when copy_destination_region is empty."
  }

  assert {
    condition     = jsondecode(aws_organizations_policy.backup_policy[0].content).plans.FedRAMPDailyBackupPlan.selections.tags.FedRAMPBackup.iam_role_arn["@@assign"] == "arn:aws-us-gov:iam::$account:role/service-role/AWSBackupDefaultServiceRole"
    error_message = "The backup role ARN must be built from the current partition."
  }
}

run "backup_policy_with_copy" {
  command = plan

  variables {
    copy_destination_region = "us-gov-east-1"
  }

  assert {
    condition = keys(jsondecode(aws_organizations_policy.backup_policy[0].content).plans.FedRAMPDailyBackupPlan.rules.DailyRule.copy_actions) == [
      "arn:aws-us-gov:backup:us-gov-east-1:$account:backup-vault:FedRAMPComplianceVault",
    ]
    error_message = "A cross-region copy must target the same vault name in copy_destination_region (CP-9, CP-6)."
  }
}

run "rejects_short_retention" {
  command = plan

  variables {
    backup_retention_days = 90
  }

  expect_failures = [var.backup_retention_days]
}


run "no_admins_means_unconditional_object_lock_deny" {
  command = plan

  variables {
    authorized_security_admin_arns = []
  }

  assert {
    condition     = !can(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyBypassOrDeleteObjectLock"]).Condition)
    error_message = "With no authorized admins, the Object Lock deny must have no condition, not an empty one (AU-9)."
  }
}

run "several_admins_are_all_exempt" {
  command = plan

  variables {
    authorized_security_admin_arns = [
      "arn:aws-us-gov:iam::123456789012:role/SecurityAdmin",
      "arn:aws-us-gov:iam::123456789012:role/BreakGlass",
    ]
  }

  assert {
    condition = toset(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyBypassOrDeleteObjectLock"]).Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
      "arn:aws-us-gov:iam::123456789012:role/SecurityAdmin",
      "arn:aws-us-gov:iam::123456789012:role/BreakGlass",
    ])
    error_message = "Every authorized admin must be exempt from the Object Lock deny."
  }
}

run "wildcard_exemptions_use_arn_not_like" {
  command = plan

  variables {
    authorized_security_admin_arns         = ["arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*"]
    internet_gateway_exempt_principal_arns = ["arn:aws-us-gov:iam::210987654321:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_NetworkAdmin_*"]
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyBypassOrDeleteObjectLock"]).Condition == { ArnNotLike = { "aws:PrincipalArn" = "arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_SecurityAdmin_*" } }
    error_message = "Wildcard admin ARNs need ArnNotLike; StringNotEquals never matches them (AU-9)."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyDirectInternetGateways"]).Condition == { ArnNotLike = { "aws:PrincipalArn" = "arn:aws-us-gov:iam::210987654321:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_NetworkAdmin_*" } }
    error_message = "Exempt principals must be excluded from the internet gateway deny with ArnNotLike (SC-7)."
  }
}

run "iam_user_deny_is_unconditional_by_default" {
  command = plan

  assert {
    condition     = !can(one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyLocalIAMUsersAndAccessKeys"]).Condition)
    error_message = "With no exempt principals, the IAM user deny must have no condition (IA-2)."
  }
}

run "iam_user_deny_exemptions_use_arn_not_like" {
  command = plan

  variables {
    iam_user_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/govcloud-org-deploy"]
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyLocalIAMUsersAndAccessKeys"]).Condition == { ArnNotLike = { "aws:PrincipalArn" = "arn:aws-us-gov:iam::*:role/govcloud-org-deploy" } }
    error_message = "Exempt principals must be excluded from the IAM user deny with ArnNotLike."
  }
}

run "govcloud_org_skips_unsupported_policy_types" {
  command = plan

  variables {
    enable_ai_opt_out_policy = false
    enable_backup_policy     = false
  }

  assert {
    condition     = length(aws_organizations_policy.ai_opt_out) == 0 && length(aws_organizations_policy_attachment.ai_opt_out_attachment) == 0
    error_message = "enable_ai_opt_out_policy = false must create and attach no AI opt-out policy."
  }

  assert {
    condition     = length(aws_organizations_policy.backup_policy) == 0 && length(aws_organizations_policy_attachment.backup_attachment) == 0
    error_message = "enable_backup_policy = false must create and attach no backup policy."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.perimeter_attachment) == 2
    error_message = "The perimeter SCP must still attach to every target."
  }

  assert {
    condition     = output.ai_opt_out_policy_id == null && output.backup_policy_id == null
    error_message = "Skipped policies must output null IDs."
  }
}

run "rejects_universal_iam_user_exemption" {
  command = plan

  variables {
    iam_user_exempt_principal_arns = ["*"]
  }

  expect_failures = [var.iam_user_exempt_principal_arns]
}

run "rejects_any_role_iam_user_exemption" {
  command = plan

  variables {
    iam_user_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/*"]
  }

  expect_failures = [var.iam_user_exempt_principal_arns]
}

run "rejects_single_char_wildcard_any_role_exemption" {
  command = plan

  variables {
    iam_user_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/?*"]
  }

  expect_failures = [var.iam_user_exempt_principal_arns]
}

run "accepts_scoped_sso_role_wildcard_exemption" {
  command = plan

  variables {
    iam_user_exempt_principal_arns = ["arn:aws-us-gov:iam::*:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*"]
  }
}

run "govcloud_defaults_skip_unsupported_policy_types" {
  command = plan

  variables {
    enable_ai_opt_out_policy = null
    enable_backup_policy     = null
  }

  assert {
    condition     = length(aws_organizations_policy.ai_opt_out) == 0 && length(aws_organizations_policy_attachment.ai_opt_out_attachment) == 0
    error_message = "In aws-us-gov the default must create no AI opt-out policy (GovCloud organizations lack the type)."
  }

  assert {
    condition     = length(aws_organizations_policy.backup_policy) == 0 && length(aws_organizations_policy_attachment.backup_attachment) == 0
    error_message = "In aws-us-gov the default must create no backup policy (GovCloud organizations lack the type)."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.perimeter_attachment) == 2 && one([for s in jsondecode(data.aws_iam_policy_document.workload_perimeter_scp.json).Statement : s if s.Sid == "DenyRootUserActions"]).Condition.StringLike["aws:PrincipalArn"] == "arn:aws-us-gov:iam::*:root"
    error_message = "The perimeter SCP must still attach to every target with aws-us-gov ARNs."
  }

  assert {
    condition     = output.ai_opt_out_policy_id == null && output.backup_policy_id == null
    error_message = "Skipped policies must output null IDs."
  }
}

run "commercial_defaults_keep_both_policies" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws"
    }
  }

  variables {
    enable_ai_opt_out_policy = null
    enable_backup_policy     = null
  }

  assert {
    condition     = length(aws_organizations_policy.ai_opt_out) == 1 && length(aws_organizations_policy.backup_policy) == 1
    error_message = "In the commercial partition the default must still create both policies."
  }

  assert {
    condition     = length(aws_organizations_policy_attachment.ai_opt_out_attachment) == 2 && length(aws_organizations_policy_attachment.backup_attachment) == 2
    error_message = "In the commercial partition both policies must attach to every target."
  }
}
