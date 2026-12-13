# Enables Amazon GuardDuty with organization auto-enrollment for new
# accounts. Deploy from the GuardDuty delegated administrator account.
#
# Unlike the CloudFormation version of this library, GuardDuty
# organization auto-enrollment IS a native Terraform resource
# (aws_guardduty_organization_configuration) — no custom scripting needed.
#
# The protections are set with feature resources. Destroying a
# feature resource only removes it from state; it does not turn the
# protection off.
#
# Control mapping:
#   Rev5 (Moderate/High): SI-4, IR-4, RA-5
#   FedRAMP 20x: KSI-CNA-EIS (automated security assessment/enforcement), KSI-INR-RPI (pattern review feeding incident response)

locals {
  # Feature name => detector status. Unlisted features are left unmanaged.
  features = merge(
    { for f in setunion(var.protection_features, var.additional_features) : f => "ENABLED" },
    { for f in var.disabled_features : f => "DISABLED" },
  )
}

resource "aws_guardduty_detector" "this" {
  enable                       = true
  finding_publishing_frequency = var.finding_publishing_frequency
}

resource "aws_guardduty_detector_feature" "this" {
  for_each = local.features

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  status      = each.value

  lifecycle {
    precondition {
      condition     = length(setintersection(setunion(var.protection_features, var.additional_features), var.disabled_features)) == 0
      error_message = "A GuardDuty feature can't be both enabled (protection_features or additional_features) and in disabled_features."
    }
  }
}

resource "aws_guardduty_organization_configuration" "this" {
  detector_id = aws_guardduty_detector.this.id
  # AWS provider v6 removed auto_enable; auto_enable_organization_members is required.
  auto_enable_organization_members = var.auto_enable_organization_members

  lifecycle {
    precondition {
      condition     = var.auto_enable || var.auto_enable_organization_members == "NONE"
      error_message = "auto_enable = false now requires auto_enable_organization_members = \"NONE\" (AWS provider v6 removed auto_enable)."
    }
    # Also what makes this resource (and the feature settings, which depend
    # on it) wait for the designation when the caller passes
    # aws_guardduty_organization_admin_account.<name>.id.
    precondition {
      condition     = var.delegated_admin_account_id == null || var.delegated_admin_account_id == data.aws_caller_identity.current.account_id
      error_message = "This module is running in account ${data.aws_caller_identity.current.account_id}, but the GuardDuty delegated administrator is ${coalesce(var.delegated_admin_account_id, "unset")}. Point the provider at the delegated administrator account."
    }
  }
}

resource "aws_guardduty_organization_configuration_feature" "this" {
  for_each = local.features

  detector_id = aws_guardduty_detector.this.id
  name        = each.key
  # Follows the member setting unless overridden, so "ALL" gives existing
  # members the protections along with the detector. Disabled features are
  # never auto-enabled for members.
  auto_enable = each.value == "DISABLED" ? "NONE" : coalesce(var.auto_enable_organization_features, var.auto_enable_organization_members)

  depends_on = [aws_guardduty_organization_configuration.this]
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}


# SNS topics encrypted with the AWS-managed key (alias/aws/sns) silently
# drop messages from events.amazonaws.com: that key's policy can't be edited to
# allow the service to use it. A customer-managed key whose policy trusts
# the publishing service is required for the notification path to work.
data "aws_iam_policy_document" "guardduty_findings_kms" {
  count = var.enable_findings_notifications ? 1 : 0

  #checkov:skip=CKV_AWS_109:KMS administrative operations require root account wildcard
  #checkov:skip=CKV_AWS_111:KMS key management requires write access for key admins
  #checkov:skip=CKV_AWS_356:KMS key policies require wildcard resource within the key definition itself
  statement {
    sid    = "AllowRootAccountAdmin"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowEventBridgePublish"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "guardduty_findings" {
  count = var.enable_findings_notifications ? 1 : 0

  description             = "KMS key for the GuardDuty findings SNS topic"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.guardduty_findings_kms[0].json
}

resource "aws_sns_topic" "guardduty_findings" {
  count = var.enable_findings_notifications ? 1 : 0

  name              = "guardduty-findings-medium-plus"
  kms_master_key_id = aws_kms_key.guardduty_findings[0].arn
  tags              = { "fedramp:security" = "true" }
}

data "aws_iam_policy_document" "guardduty_findings_topic" {
  count = var.enable_findings_notifications ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sns:Publish"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    resources = [aws_sns_topic.guardduty_findings[0].arn]

    # Only this module's rule may publish (confused-deputy guard).
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.guardduty_findings[0].arn]
    }
  }
}

resource "aws_sns_topic_policy" "guardduty_findings" {
  count = var.enable_findings_notifications ? 1 : 0

  arn    = aws_sns_topic.guardduty_findings[0].arn
  policy = data.aws_iam_policy_document.guardduty_findings_topic[0].json
}

resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  count = var.enable_findings_notifications ? 1 : 0

  name        = "guardduty-findings-to-sns"
  description = "Route GuardDuty findings of Medium severity or higher for alerting/incident response."

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 4] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_findings" {
  count = var.enable_findings_notifications ? 1 : 0

  rule = aws_cloudwatch_event_rule.guardduty_findings[0].name
  arn  = aws_sns_topic.guardduty_findings[0].arn
}
