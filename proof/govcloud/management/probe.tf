# What probe.py needs: a capture queue in each account that owns SNS
# topics, one non-exempt role in dev, and the probe output.

# --- Notification capture -----------------------------------------------------

locals {
  management_topics = {
    trail = module.org_cloudtrail.sns_topic_arn
    cis   = module.logging_monitoring.cis_alarms_topic_arn
    tls   = module.weak_tls_traffic_detector.sns_topic_arn
    idc   = module.identity_center_access_auditor.sns_topic_arn
    stale = module.stale_account_detector.sns_topic_arn
    tpa   = module.trust_policy_auditor.sns_topic_arn
  }
  security_topics = {
    guardduty = module.guardduty_org.findings_topic_arn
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
      Condition = { ArnEquals = { "aws:SourceArn" = values(local.management_topics) } }
    }]
  })
}

resource "aws_sns_topic_subscription" "capture" {
  for_each  = local.management_topics
  topic_arn = each.value
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.capture.arn
}

resource "aws_sqs_queue" "security_capture" {
  #checkov:skip=CKV_AWS_27: SSE-SQS is enough for a queue that holds test notifications for one run.
  provider                  = aws.security
  name                      = "${local.name}-capture"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 3600
}

resource "aws_sqs_queue_policy" "security_capture" {
  provider  = aws.security
  queue_url = aws_sqs_queue.security_capture.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "sns.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.security_capture.arn
      Condition = { ArnEquals = { "aws:SourceArn" = values(local.security_topics) } }
    }]
  })
}

resource "aws_sns_topic_subscription" "security_capture" {
  provider  = aws.security
  for_each  = local.security_topics
  topic_arn = each.value
  protocol  = "sqs"
  endpoint  = aws_sqs_queue.security_capture.arn
}

# --- Cross-account trust the auditor should flag -----------------------------

# An AWS-owned account outside the organization (the region's load balancer
# log account), so the trust is real but nobody can use it: the role also has
# no permissions and an explicit deny.
data "aws_elb_service_account" "outside" {}

resource "aws_iam_role" "tpa_outside_org" {
  name = "${local.name}-tpa-outside-org"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = data.aws_elb_service_account.outside.arn }
    }]
  })
}

resource "aws_iam_role_policy" "tpa_outside_org" {
  name = "deny-everything"
  role = aws_iam_role.tpa_outside_org.id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

# --- Non-exempt role in dev ---------------------------------------------------

# Tagged like the library's own log keys, so DenySecurityKeyPolicyChanges
# covers it. Encrypts nothing.
resource "aws_kms_key" "scp_probe" {
  #checkov:skip=CKV2_AWS_64: Fixture. The default key policy (account root) is what the probe needs.
  provider                = aws.dev
  description             = "Proof fixture for org-scp-boundary. Encrypts nothing."
  enable_key_rotation     = true
  deletion_window_in_days = 7
  tags                    = { "fedramp:security" = "true" }
}

# Its name matches none of the SCP exemptions, so the NonProd SCPs apply to
# it. probe.py assumes it from the management AccountAdmin session and
# makes three calls that change nothing: a DryRun CreateInternetGateway
# (org-governance), DeleteConfigRule on a rule that does not exist, and
# UntagResource on the key above for a tag it does not have
# (org-scp-boundary). No other org SCP denies these calls, so an
# AccessDenied naming a service control policy can only come from these two.

resource "aws_iam_role" "scp_probe" {
  provider = aws.dev
  name     = "${local.name}-scp-probe"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "arn:${local.partition}:iam::${var.management_account_id}:root" }
      Condition = {
        ArnLike = { "aws:PrincipalArn" = "arn:${local.partition}:iam::${var.management_account_id}:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_AccountAdmin_*" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "scp_probe" {
  #checkov:skip=CKV_AWS_290: Fixture. The role exists only to show that the SCPs deny these two calls; no Config rule exists.
  #checkov:skip=CKV_AWS_355: Fixture. Config rule ARNs use the rule ID, which is unknown before the call.
  provider = aws.dev
  name     = "scp-probe"
  role     = aws_iam_role.scp_probe.id

  # Allowed by IAM, so only an SCP can deny them.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "ec2:CreateInternetGateway"
        Resource = "arn:${local.partition}:ec2:${local.region}:${var.dev_account_id}:internet-gateway/*"
      },
      {
        # Config is off in dev and no rule exists; the probe names a rule
        # that does not exist either way.
        Effect = "Allow"
        Action = "config:DeleteConfigRule"
        # Config rule ARNs carry the rule ID, not its name, so a name-scoped
        # ARN never matched and IAM, not the SCP, denied the first probe.
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "kms:UntagResource"
        Resource = aws_kms_key.scp_probe.arn
      },
    ]
  })
}

# --- What probe.py reads ------------------------------------------------------

output "probe" {
  description = "Names and ARNs probe.py needs."
  value = {
    region                  = local.region
    management_account_id   = var.management_account_id
    security_account_id     = var.security_account_id
    dev_account_id          = var.dev_account_id
    nonprod_ou_id           = var.nonprod_ou_id
    exempt_principal_arns   = local.exempt_principal_arns
    trail_arn               = module.org_cloudtrail.trail_arn
    trail_bucket            = module.org_cloudtrail.log_bucket_name
    trail_access_log_bucket = module.org_cloudtrail.access_log_bucket_name
    trail_log_group         = module.org_cloudtrail.log_group_name
    trail_kms_key_arn       = module.org_cloudtrail.kms_key_arn
    tls_lambda              = module.weak_tls_traffic_detector.lambda_function_arn
    idc_lambda              = module.identity_center_access_auditor.lambda_function_arn
    stale_lambda            = module.stale_account_detector.lambda_function_arn
    stale_member_role_name  = var.stale_member_role_name
    workload_perimeter_scp  = module.org_governance.workload_perimeter_policy_id
    ai_opt_out_policy       = module.org_governance.ai_opt_out_policy_id
    backup_policy           = module.org_governance.backup_policy_id
    boundary_scp            = module.org_scp_boundary.policy_id
    scp_probe_role_arn      = aws_iam_role.scp_probe.arn
    scp_probe_key_arn       = aws_kms_key.scp_probe.arn
    tpa_lambda              = module.trust_policy_auditor.lambda_function_arn
    tpa_outside_org_role    = aws_iam_role.tpa_outside_org.arn
    config_recorder         = module.security_config.config_recorder_name
    guardduty_detector_id   = module.guardduty_org.detector_id
    capture_queue_url       = aws_sqs_queue.capture.id
    security_capture_url    = aws_sqs_queue.security_capture.id
    management_topics       = local.management_topics
    security_topics         = local.security_topics
  }
}

output "stale_account_detector_role_arn" {
  description = "Role the dev member stack's read role must trust."
  value       = module.stale_account_detector.lambda_role_arn
}

output "member_role_policy_json" {
  description = "Policy for the dev member stack's read role."
  value       = module.stale_account_detector.member_role_policy_json
}
