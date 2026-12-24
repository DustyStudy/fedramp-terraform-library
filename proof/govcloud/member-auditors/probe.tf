# Notification capture and what probe.py reads.

locals {
  topics = {
    rds   = module.rds_access_auditor.sns_topic_arn
    tpa   = module.trust_policy_auditor.sns_topic_arn
    burst = module.burst_detector.sns_topic_arn
  }
}

resource "aws_sqs_queue" "capture" {
  #checkov:skip=CKV_AWS_27: SSE-SQS is enough for a queue that holds test notifications for one run.
  name                      = "${local.name}-auditors-capture"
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

output "probe" {
  description = "Names and ARNs probe.py needs."
  value = {
    region                   = local.region
    dev_account_id           = var.dev_account_id
    management_account_id    = var.management_account_id
    cross_account_fixture_id = var.cross_account_fixture_id
    rds_lambda               = module.rds_access_auditor.lambda_function_arn
    tpa_lambda               = module.trust_policy_auditor.lambda_function_arn
    burst_lambda             = module.burst_detector.lambda_function_arn
    topics                   = local.topics
    capture_queue_url        = aws_sqs_queue.capture.id
    trail_arn                = aws_cloudtrail.this.arn
    trail_log_group          = aws_cloudwatch_log_group.trail.name
    secret_id                = aws_secretsmanager_secret.probe.name
    # member-network's two databases
    weak_db                 = "${local.name}-weak"
    hardened_db             = "${local.name}-postgres"
    burst_actor_role_arn    = aws_iam_role.burst_actor.arn
    tpa_cross_account_role  = aws_iam_role.tpa_cross_account.arn
    tpa_oidc_role           = aws_iam_role.tpa_oidc.arn
    oidc_provider_arn       = aws_iam_openid_connect_provider.fake.arn
    stale_read_role_arn     = aws_iam_role.stale_read.arn
    stale_detector_role_arn = "arn:${local.partition}:iam::${var.management_account_id}:role/${var.stale_detector_role_name}"
  }
}

output "stale_read_role_arn" {
  description = "The member role the management stack's stale-account detector assumes in dev."
  value       = aws_iam_role.stale_read.arn
}
