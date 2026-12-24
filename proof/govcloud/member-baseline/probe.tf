# What probe.py needs: a capture queue on both SNS topics, two roles the
# controls must stop, and the probe output.

locals {
  topics = {
    incident   = module.incident_notifications.incident_notification_topic_arn
    root_usage = module.iam_access_control.root_usage_alert_topic_arn
  }
}

resource "aws_sqs_queue" "capture" {
  #checkov:skip=CKV_AWS_27: SSE-SQS is enough for a queue that holds test notifications for one run.
  name                      = "${local.name}-capture"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 3600
}

resource "aws_sqs_queue_policy" "capture" {
  queue_url = aws_sqs_queue.capture.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sns.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.capture.arn
      Condition = { ArnEquals = { "aws:SourceArn" = values(local.topics) } }
    }]
  })
}

resource "aws_sns_topic_subscription" "capture" {
  for_each  = local.topics
  topic_arn = each.value
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.capture.arn

  depends_on = [aws_sqs_queue_policy.capture]
}

# --- Roles the controls must stop ----------------------------------------------
# Both are allowed by IAM to make calls that would change nothing, so a denial
# can only come from the control under test.

data "aws_iam_policy_document" "probe_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${var.dev_account_id}:root"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:PrincipalArn"
      values   = [data.aws_iam_session_context.current.issuer_arn]
    }
  }
}

# Carries the developer permissions boundary.
resource "aws_iam_role" "boundary_probe" {
  name                 = "${local.name}-boundary-probe"
  assume_role_policy   = data.aws_iam_policy_document.probe_assume.json
  permissions_boundary = module.iam_access_control.permission_boundary_arn
}

resource "aws_iam_role_policy" "boundary_probe" {
  name = "boundary-probe"
  role = aws_iam_role.boundary_probe.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["sns:GetTopicAttributes", "sns:SetSubscriptionAttributes", "sns:TagResource"]
        Resource = [local.topics.root_usage, "${local.topics.root_usage}:*"]
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetBucketVersioning", "s3:PutBucketVersioning"]
        Resource = "arn:${local.partition}:s3:::${module.config_conformance_pack.config_bucket_name}"
      },
    ]
  })
}

# Not in the backup vault's exemption list.
data "aws_backup_vault" "protected" {
  name       = "${local.name}-backup-vault"
  depends_on = [module.account_baseline]
}

resource "aws_iam_role" "backup_probe" {
  name               = "${local.name}-backup-probe"
  assume_role_policy = data.aws_iam_policy_document.probe_assume.json
}

resource "aws_iam_role_policy" "backup_probe" {
  name = "backup-probe"
  role = aws_iam_role.backup_probe.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["kms:GetKeyPolicy", "kms:PutKeyPolicy"]
        Resource = data.aws_backup_vault.protected.kms_key_arn
      },
      {
        Effect = "Allow"
        Action = "backup:DeleteRecoveryPoint"
        # The one recovery point probe.py names; it does not exist.
        Resource = "arn:${local.partition}:ec2:${local.region}::snapshot/snap-00000000000000000"
      },
    ]
  })
}

output "probe" {
  description = "Names and ARNs probe.py needs."
  value = {
    region                   = local.region
    partition                = data.aws_partition.current.partition
    dev_account_id           = var.dev_account_id
    ebs_kms_key_arn          = module.account_baseline.ebs_kms_key_arn
    backup_vault_arn         = module.account_baseline.backup_vault_arn
    external_access_analyzer = module.iam_access_control.external_access_analyzer_arn
    unused_access_analyzer   = module.iam_access_control.unused_access_analyzer_arn # null: opted out
    unused_analyzer_name     = "fedramp-moderate-unused-analyzer"                   # the module's fixed name
    permission_boundary_arn  = module.iam_access_control.permission_boundary_arn
    require_mfa_group        = module.iam_access_control.require_mfa_group_name
    ecr_repository_arn       = module.ecr_hardened.repository_arn
    ecs_cluster_arn          = module.ecs_fargate_hardened.cluster_arn
    ecs_log_group_arn        = module.ecs_fargate_hardened.log_group_arn
    waf_web_acl_arn          = module.waf_hardened.web_acl_arn
    waf_web_acl_id           = module.waf_hardened.web_acl_id
    patch_baseline_id        = module.ssm_patching_hardened.patch_baseline_id
    maintenance_window_id    = module.ssm_patching_hardened.maintenance_window_id
    patch_logs_bucket_arn    = module.ssm_patching_hardened.patch_logs_bucket_arn
    config_bucket            = module.config_conformance_pack.config_bucket_name
    config_recorder          = module.config_conformance_pack.config_recorder_name
    config_kms_key_arn       = module.config_conformance_pack.kms_key_arn
    conformance_pack         = module.config_conformance_pack.conformance_pack_name
    capture_queue_url        = aws_sqs_queue.capture.id
    root_usage_subscription  = aws_sns_topic_subscription.capture["root_usage"].arn
    boundary_probe_role_arn  = aws_iam_role.boundary_probe.arn
    backup_probe_role_arn    = aws_iam_role.backup_probe.arn
    topics                   = local.topics
  }
}
