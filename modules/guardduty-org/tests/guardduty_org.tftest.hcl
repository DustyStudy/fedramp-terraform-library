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
  target = data.aws_caller_identity.current
  values = {
    account_id = "123456789012"
  }
}

override_data {
  target = data.aws_partition.current
  values = {
    partition = "aws"
  }
}

run "detector_enables_all_classic_protections" {
  command = plan

  assert {
    condition     = aws_guardduty_detector.this.enable
    error_message = "The GuardDuty detector must be enabled (SI-4)."
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_detector_feature.this : f.status == "ENABLED"])
    error_message = "Every protection must be on."
  }

  assert {
    condition     = toset(keys(aws_guardduty_detector_feature.this)) == toset(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS"])
    error_message = "S3, EKS audit log, EBS malware, RDS login and Lambda network protection must all be managed."
  }

  assert {
    condition     = keys(aws_guardduty_detector_feature.this) == keys(aws_guardduty_organization_configuration_feature.this)
    error_message = "New member accounts must get the same protections as this account."
  }
}

run "additional_features_can_be_turned_off" {
  command = plan

  variables {
    additional_features = []
  }

  assert {
    condition     = toset(keys(aws_guardduty_detector_feature.this)) == toset(["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION"])
    error_message = "additional_features = [] must leave only the classic protections."
  }
}

run "rejects_unsupported_features" {
  command = plan

  variables {
    additional_features = ["RUNTIME_MONITORING"]
  }

  expect_failures = [var.additional_features]
}

run "new_accounts_are_enrolled" {
  command = plan

  assert {
    condition     = aws_guardduty_organization_configuration.this.auto_enable_organization_members == "NEW"
    error_message = "Accounts joining the organization must be enrolled automatically by default."
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_organization_configuration_feature.this : f.auto_enable == "NEW"])
    error_message = "Each protection must be turned on for accounts that join the organization."
  }
}

run "findings_alert_at_medium_or_higher" {
  command = plan

  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.guardduty_findings[0].event_pattern).detail.severity[0].numeric == [">=", 4]
    error_message = "The EventBridge rule must route findings of severity 4 (Medium) and above."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.guardduty_findings_kms[0].json).Statement :
      try(s.Principal.Service, "") == "events.amazonaws.com" if s.Effect == "Allow"
    ])
    error_message = "The topic CMK must trust EventBridge, or findings are silently dropped."
  }
}

run "auto_enable_false_requires_none" {
  command = plan

  variables {
    auto_enable = false
  }

  expect_failures = [aws_guardduty_organization_configuration.this]
}

run "rejects_unknown_publishing_frequency" {
  command = plan

  variables {
    finding_publishing_frequency = "FIVE_MINUTES"
  }

  expect_failures = [var.finding_publishing_frequency]
}

run "features_follow_the_member_setting" {
  command = plan

  variables {
    auto_enable_organization_members = "ALL"
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_organization_configuration_feature.this : f.auto_enable == "ALL"])
    error_message = "With members set to ALL, existing accounts must get every protection, not only a detector."
  }
}

run "feature_setting_can_be_overridden" {
  command = plan

  variables {
    auto_enable_organization_members  = "ALL"
    auto_enable_organization_features = "NEW"
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_organization_configuration_feature.this : f.auto_enable == "NEW"])
    error_message = "auto_enable_organization_features must override the member setting."
  }
}

run "rejects_unknown_feature_setting" {
  command = plan

  variables {
    auto_enable_organization_features = "SOME"
  }

  expect_failures = [var.auto_enable_organization_features]
}

run "findings_path_is_on_by_default" {
  command = plan

  assert {
    condition     = length(aws_kms_key.guardduty_findings) == 1 && length(aws_sns_topic.guardduty_findings) == 1 && length(aws_cloudwatch_event_target.guardduty_findings) == 1
    error_message = "The findings rule, topic and CMK must stay on by default."
  }
}

run "protection_features_pick_the_paid_protections" {
  command = plan

  variables {
    protection_features = ["S3_DATA_EVENTS"]
    additional_features = []
  }

  assert {
    condition     = keys(aws_guardduty_detector_feature.this) == ["S3_DATA_EVENTS"] && aws_guardduty_detector_feature.this["S3_DATA_EVENTS"].status == "ENABLED"
    error_message = "Only the listed protection may be enabled."
  }
}

run "low_cost_org_turns_paid_protections_off" {
  command = plan

  variables {
    protection_features              = []
    additional_features              = []
    disabled_features                = ["S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING"]
    auto_enable_organization_members = "ALL"
    enable_findings_notifications    = false
  }

  assert {
    condition     = length(aws_guardduty_detector_feature.this) == 6 && alltrue([for f in aws_guardduty_detector_feature.this : f.status == "DISABLED"])
    error_message = "Every listed protection must be DISABLED on the detector."
  }

  assert {
    condition     = alltrue([for f in aws_guardduty_organization_configuration_feature.this : f.auto_enable == "NONE"])
    error_message = "Disabled protections must never be auto-enabled for members, even with members set to ALL."
  }

  assert {
    condition     = aws_guardduty_detector.this.enable && aws_guardduty_organization_configuration.this.auto_enable_organization_members == "ALL"
    error_message = "The detector and member enrollment must stay on (SI-4)."
  }

  assert {
    condition     = length(aws_kms_key.guardduty_findings) == 0 && length(aws_sns_topic.guardduty_findings) == 0 && length(aws_cloudwatch_event_rule.guardduty_findings) == 0 && output.findings_topic_arn == null
    error_message = "enable_findings_notifications = false must create no rule, topic or key."
  }
}

run "rejects_a_feature_both_enabled_and_disabled" {
  command = plan

  variables {
    disabled_features = ["S3_DATA_EVENTS"]
  }

  expect_failures = [aws_guardduty_detector_feature.this]
}

run "rejects_unknown_protection_features" {
  command = plan

  variables {
    protection_features = ["RDS_LOGIN_EVENTS"]
  }

  expect_failures = [var.protection_features]
}

run "rejects_unknown_disabled_features" {
  command = plan

  variables {
    disabled_features = ["MALWARE"]
  }

  expect_failures = [var.disabled_features]
}

run "govcloud_partition_arns" {
  command = plan

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.guardduty_findings_kms[0].json).Statement : s if s.Sid == "AllowRootAccountAdmin"]).Principal.AWS == "arn:aws-us-gov:iam::123456789012:root"
    error_message = "The topic CMK policy must build the root ARN from the GovCloud partition."
  }
}

run "accepts_the_delegated_admin_account" {
  command = plan

  variables {
    delegated_admin_account_id = "123456789012"
  }
}

run "rejects_running_outside_the_delegated_admin_account" {
  command = plan

  variables {
    delegated_admin_account_id = "999999999999"
  }

  expect_failures = [aws_guardduty_organization_configuration.this]
}

run "kms_deletion_window_can_be_shortened" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.guardduty_findings[0].deletion_window_in_days == 7
    error_message = "The module KMS key must use kms_key_deletion_window_in_days."
  }
}

run "rejects_fractional_kms_deletion_window" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7.5
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}
