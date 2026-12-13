locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition
  trail_arn  = "arn:${data.aws_partition.current.partition}:cloudtrail:${local.region}:${data.aws_caller_identity.current.account_id}:trail/${var.trail_name}"

  # Bucket ARNs are built from names so the policies below render at plan
  # time and show up in full in plan output for review.
  create_bucket          = var.existing_bucket_name == null
  create_kms_key         = var.existing_kms_key_arn == null
  kms_key_arn            = local.create_kms_key ? aws_kms_key.cloudtrail[0].arn : var.existing_kms_key_arn
  trail_bucket_name      = coalesce(var.existing_bucket_name, "${var.trail_name}-logs-${local.account_id}-${local.region}")
  trail_bucket_arn       = "arn:${local.partition}:s3:::${local.trail_bucket_name}"
  access_log_bucket_name = "${var.trail_name}-access-logs-${local.account_id}-${local.region}"
  access_log_bucket_arn  = "arn:${local.partition}:s3:::${local.access_log_bucket_name}"
}

# KMS Key Policy for CloudTrail
data "aws_iam_policy_document" "cloudtrail_kms" {
  count = local.create_kms_key ? 1 : 0

  #checkov:skip=CKV_AWS_109:KMS administrative and service operations require root wildcard scoping
  #checkov:skip=CKV_AWS_111:KMS key management requires constrained write access
  #checkov:skip=CKV_AWS_356:KMS key policies require wildcard resource within the key definition itself
  statement {
    sid    = "AllowRootAccountAdmin"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudTrailEncrypt"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt", "kms:DescribeKey"]
    resources = ["*"]

    # aws:SourceArn is the condition key CloudTrail documents for its KMS
    # calls. aws:SourceOrgID is not documented for them, and a condition on
    # a key CloudTrail does not send would stop every log delivery.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudtrail:${local.region}:${local.account_id}:trail/${var.trail_name}"]
    }
  }

  statement {
    sid    = "AllowCloudWatchLogsDecrypt"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:${var.trail_name}-logs"]
    }
  }
}

resource "aws_kms_key" "cloudtrail" {
  count = local.create_kms_key ? 1 : 0

  description             = "KMS key for Org CloudTrail compliance"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.cloudtrail_kms[0].json
  tags                    = { "fedramp:security" = "true" }
}

resource "aws_sns_topic" "cloudtrail_alerts" {
  count = var.enable_sns_notifications ? 1 : 0

  name              = "${var.trail_name}-alerts"
  kms_master_key_id = local.kms_key_arn
  tags              = { "fedramp:security" = "true" }
}

# CloudTrail refuses to use a topic it isn't allowed to publish to, and
# without a source condition any account's trail could publish here.
data "aws_iam_policy_document" "cloudtrail_alerts_topic" {
  count = var.enable_sns_notifications ? 1 : 0

  statement {
    sid       = "AllowCloudTrailPublish"
    effect    = "Allow"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.cloudtrail_alerts[0].arn]

    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_sns_topic_policy" "cloudtrail_alerts" {
  count = var.enable_sns_notifications ? 1 : 0

  arn    = aws_sns_topic.cloudtrail_alerts[0].arn
  policy = data.aws_iam_policy_document.cloudtrail_alerts_topic[0].json
}

# --- Trail Access Log Bucket ---
resource "aws_s3_bucket" "trail_access_log" {
  #checkov:skip=CKV_AWS_18:Access log bucket is the terminal sink and cannot log to itself
  #checkov:skip=CKV_AWS_144:Cross-region replication not required for access logs
  #checkov:skip=CKV2_AWS_62:Access log bucket does not require event notifications
  #checkov:skip=CKV_AWS_145:S3 server access log destinations only support SSE-S3, not SSE-KMS
  count = local.create_bucket ? 1 : 0

  bucket = local.access_log_bucket_name
  tags   = { "fedramp:security" = "true" }
}

resource "aws_s3_bucket_public_access_block" "trail_access_log" {
  count = local.create_bucket ? 1 : 0

  bucket                  = aws_s3_bucket.trail_access_log[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "trail_access_log" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail_access_log[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

# S3 server access logging cannot deliver to a bucket whose default
# encryption is SSE-KMS (an AWS platform restriction on the feature), so
# this terminal sink uses SSE-S3. Log delivery would otherwise fail silently.
resource "aws_s3_bucket_server_side_encryption_configuration" "trail_access_log" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail_access_log[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "trail_access_log_bucket" {
  count = local.create_bucket ? 1 : 0

  statement {
    sid    = "S3ServerAccessLogsPolicy"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${local.access_log_bucket_arn}/*"]

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.trail_bucket_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.access_log_bucket_arn, "${local.access_log_bucket_arn}/*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail_access_log" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail_access_log[0].id
  policy = data.aws_iam_policy_document.trail_access_log_bucket[0].json
}

resource "aws_s3_bucket_lifecycle_configuration" "trail_access_log" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail_access_log[0].id
  rule {
    id     = "abort-failed-uploads-and-expire"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
    expiration {
      days = var.s3_log_retention_days
    }
    # Buckets are versioned: expiration only adds a delete marker, so the
    # old version must be expired too or the log is kept forever. 30 days
    # leaves a window to recover a log deleted early.
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

# --- Main CloudTrail Bucket ---
resource "aws_s3_bucket" "trail" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is NOT configured by this module. If your contingency plan needs off-site log copies, add S3 replication, or tag the bucket Backup=true (versioning required) and set org-governance copy_destination_region
  #checkov:skip=CKV2_AWS_62:CloudTrail directly delivers logs to S3 and CloudWatch
  count = local.create_bucket ? 1 : 0

  bucket = local.trail_bucket_name
  tags   = { "fedramp:security" = "true" }
}

resource "aws_s3_bucket_public_access_block" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket                  = aws_s3_bucket.trail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

# Write-once log files (AU-9), opt-in. S3 allows Object Lock on an existing
# versioned bucket, so turning this on does not replace the bucket.
resource "aws_s3_bucket_object_lock_configuration" "trail" {
  count  = local.create_bucket && var.object_lock_retention_days != null ? 1 : 0
  bucket = aws_s3_bucket.trail[0].id

  rule {
    default_retention {
      mode = var.object_lock_mode
      days = var.object_lock_retention_days
    }
  }

  lifecycle {
    precondition {
      condition     = var.object_lock_retention_days <= var.s3_log_retention_days
      error_message = "object_lock_retention_days must not exceed s3_log_retention_days, or logs would be locked past their expiry."
    }
  }

  depends_on = [aws_s3_bucket_versioning.trail]
}

resource "aws_s3_bucket_logging" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket        = aws_s3_bucket.trail[0].id
  target_bucket = aws_s3_bucket.trail_access_log[0].id
  target_prefix = "trail-logs/"

  depends_on = [aws_s3_bucket_policy.trail_access_log]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail[0].id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = local.kms_key_arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail[0].id
  rule {
    id     = "abort-failed-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
  rule {
    id     = "archive-and-expire"
    status = "Enabled"
    filter {}
    transition {
      days          = 90
      storage_class = "STANDARD_IA"
    }
    transition {
      days          = 365
      storage_class = "GLACIER"
    }
    expiration {
      days = var.s3_log_retention_days
    }
    # Buckets are versioned: expiration only adds a delete marker, so the
    # old version must be expired too or the log is kept forever. 30 days
    # leaves a window to recover a log deleted early.
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "s3_cloudtrail_policy" {
  count = local.create_bucket ? 1 : 0

  statement {
    sid    = "AWSCloudTrailAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [local.trail_bucket_arn]

    # Without a source condition, any AWS account's CloudTrail trail could
    # be pointed at this bucket (confused deputy). Pin to this trail.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid    = "AWSCloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${local.trail_bucket_arn}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.trail_bucket_arn, "${local.trail_bucket_arn}/*"]

    principals {
      type        = "AWS"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  count = local.create_bucket ? 1 : 0

  bucket = aws_s3_bucket.trail[0].id
  policy = data.aws_iam_policy_document.s3_cloudtrail_policy[0].json
}

# --- CloudWatch Logs Integration ---
resource "aws_cloudwatch_log_group" "trail" {
  #checkov:skip=CKV_AWS_158:KMS encryption managed via CloudTrail KMS CMK integration
  count = var.enable_cloudwatch_logs ? 1 : 0

  name              = "${var.trail_name}-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = local.kms_key_arn
}

data "aws_iam_policy_document" "cloudtrail_to_cloudwatch_assume" {
  count = var.enable_cloudwatch_logs ? 1 : 0

  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    # Only this account's trail may assume the role (confused deputy).
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_iam_role" "cloudtrail_to_cloudwatch" {
  count = var.enable_cloudwatch_logs ? 1 : 0

  name               = "${var.trail_name}-cloudtrail-to-cloudwatch"
  assume_role_policy = data.aws_iam_policy_document.cloudtrail_to_cloudwatch_assume[0].json
}

data "aws_iam_policy_document" "cloudtrail_to_cloudwatch_policy" {
  count = var.enable_cloudwatch_logs ? 1 : 0

  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.trail[0].arn}:*"]
  }
}

resource "aws_iam_role_policy" "cloudtrail_to_cloudwatch" {
  count = var.enable_cloudwatch_logs ? 1 : 0

  name   = "cloudtrail-cloudwatch-delivery"
  role   = aws_iam_role.cloudtrail_to_cloudwatch[0].id
  policy = data.aws_iam_policy_document.cloudtrail_to_cloudwatch_policy[0].json
}

# --- CloudTrail Resource ---
resource "aws_cloudtrail" "org" {
  #checkov:skip=CKV2_AWS_10:CloudWatch Logs delivery is on by default; enable_cloudwatch_logs = false is a deliberate low-cost opt-out (logs stay in S3)
  name                          = var.trail_name
  is_organization_trail         = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
  include_global_service_events = true
  s3_bucket_name                = local.create_bucket ? aws_s3_bucket.trail[0].id : var.existing_bucket_name
  s3_key_prefix                 = var.s3_key_prefix
  kms_key_id                    = local.kms_key_arn
  cloud_watch_logs_group_arn    = var.enable_cloudwatch_logs ? "${aws_cloudwatch_log_group.trail[0].arn}:*" : null
  cloud_watch_logs_role_arn     = one(aws_iam_role.cloudtrail_to_cloudwatch[*].arn)
  sns_topic_name                = one(aws_sns_topic.cloudtrail_alerts[*].name) # name, not ARN: AWS returns the name, so an ARN diffs on every plan

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    dynamic "data_resource" {
      for_each = var.log_s3_data_events ? [1] : []
      content {
        type = "AWS::S3::Object"
        # This is CloudTrail's documented partial-ARN form meaning "all S3
        # buckets in the account" — not a bug, and not a placeholder. The
        # partition prefix is still interpolated for GovCloud correctness
        # since every real ARN (including partial ones) is partition-scoped;
        # AWS's docs don't explicitly confirm this exact partial form
        # changes in GovCloud, but there's no evidence it's a partition-
        # invariant magic string either, so this errs toward consistency.
        values = ["arn:${local.partition}:s3"]
      }
    }
  }

  depends_on = [aws_s3_bucket_policy.trail, aws_sns_topic_policy.cloudtrail_alerts]
}
