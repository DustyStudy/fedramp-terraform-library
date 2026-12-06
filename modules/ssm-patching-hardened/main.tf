locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition

  create_access_log_bucket = var.access_log_bucket == null
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

# KMS CMK for SSM Patch Logs and Output Encryption (FedRAMP SC-13/AU-9)
data "aws_iam_policy_document" "ssm_kms" {
  #checkov:skip=CKV_AWS_109:KMS root account administrative scoping
  #checkov:skip=CKV_AWS_111:KMS key management write access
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

  # Nothing else is granted here. Patch output is written by SSM Agent with
  # the managed node's instance profile, which gets key use from the
  # patch-log-writer policy below; the statement above is what lets an IAM
  # policy grant it.
}

resource "aws_kms_key" "ssm" {
  description             = "KMS Key for FedRAMP SSM Patch Manager Logs and Output Encryption"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.ssm_kms.json
}

# S3 Bucket for Patch Execution Logs with SSE-KMS
resource "aws_s3_bucket" "patch_logs" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is NOT configured by this module. If your contingency plan needs off-site log copies, add S3 replication, or tag the bucket Backup=true (versioning required) and set org-governance copy_destination_region
  #checkov:skip=CKV_AWS_145:KMS CMK encryption enforced below
  #checkov:skip=CKV_AWS_21:Versioning enabled below
  #checkov:skip=CKV2_AWS_62:Event notifications are not required for internal SSM patch command logs
  bucket        = "${var.environment}-fedramp-ssm-patch-logs-${local.account_id}"
  force_destroy = false
}

# Server access logs for the patch-log bucket (AU-2): to access_log_bucket
# when given, otherwise to the sink bucket this module creates below.
resource "aws_s3_bucket_logging" "patch_logs" {
  bucket        = aws_s3_bucket.patch_logs.id
  target_bucket = local.create_access_log_bucket ? aws_s3_bucket.access_logs[0].id : var.access_log_bucket
  target_prefix = "ssm-patch-logs/"

  # S3 must be allowed to write before logging is switched on.
  depends_on = [aws_s3_bucket_policy.access_logs]
}

# --- Access-log bucket (terminal sink), only when access_log_bucket is null ---

resource "aws_s3_bucket" "access_logs" {
  #checkov:skip=CKV_AWS_18:This bucket IS the access-log destination for the patch-log bucket. A log-destination bucket logging to itself is a circular anti-pattern AWS advises against, so this is the terminal sink.
  #checkov:skip=CKV_AWS_145:S3 server access logs must land in a bucket encrypted with SSE-S3, not SSE-KMS: an AWS restriction on the access-logging feature.
  #checkov:skip=CKV_AWS_144:Cross-region replication is NOT configured by this module. If your contingency plan needs off-site log copies, add S3 replication, or tag the bucket Backup=true (versioning required) and set org-governance copy_destination_region
  #checkov:skip=CKV2_AWS_62:Event notifications are not required for an access-log sink
  count         = local.create_access_log_bucket ? 1 : 0
  bucket        = "${var.environment}-fedramp-ssm-patch-access-logs-${local.account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  count  = local.create_access_log_bucket ? 1 : 0
  bucket = aws_s3_bucket.access_logs[0].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  count                   = local.create_access_log_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.access_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "access_logs" {
  count  = local.create_access_log_bucket ? 1 : 0
  bucket = aws_s3_bucket.access_logs[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  count  = local.create_access_log_bucket ? 1 : 0
  bucket = aws_s3_bucket.access_logs[0].id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    expiration {
      days = 365
    }

    # Versioned bucket: expiration only adds a delete marker, so the old
    # version must be expired too or the log is kept forever.
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

data "aws_iam_policy_document" "access_logs_bucket" {
  count = local.create_access_log_bucket ? 1 : 0

  statement {
    sid    = "S3ServerAccessLogsPolicy"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs[0].arn}/*"]

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [aws_s3_bucket.patch_logs.arn]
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
    resources = [aws_s3_bucket.access_logs[0].arn, "${aws_s3_bucket.access_logs[0].arn}/*"]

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

resource "aws_s3_bucket_policy" "access_logs" {
  count  = local.create_access_log_bucket ? 1 : 0
  bucket = aws_s3_bucket.access_logs[0].id
  policy = data.aws_iam_policy_document.access_logs_bucket[0].json
}

resource "aws_s3_bucket_versioning" "patch_logs" {
  bucket = aws_s3_bucket.patch_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "patch_logs" {
  bucket = aws_s3_bucket.patch_logs.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.ssm.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "patch_logs" {
  bucket                  = aws_s3_bucket.patch_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Patch output can include package and host detail: require TLS (SC-8).
data "aws_iam_policy_document" "patch_logs_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.patch_logs.arn, "${aws_s3_bucket.patch_logs.arn}/*"]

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

resource "aws_s3_bucket_policy" "patch_logs" {
  bucket = aws_s3_bucket.patch_logs.id
  policy = data.aws_iam_policy_document.patch_logs_bucket.json
}

# Lifecycle Management for Patch Log Retention & Multipart Cleanup (CKV2_AWS_61 / CKV_AWS_300)
resource "aws_s3_bucket_lifecycle_configuration" "patch_logs" {
  bucket = aws_s3_bucket.patch_logs.id

  rule {
    id     = "fedramp-patch-log-retention"
    status = "Enabled"

    filter {}

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }

    transition {
      days          = 90
      storage_class = "GLACIER"
    }

    noncurrent_version_transition {
      noncurrent_days = 30
      storage_class   = "GLACIER"
    }

    noncurrent_version_expiration {
      noncurrent_days = 365
    }
  }
}

# FedRAMP Custom Linux Patch Baseline (Auto-approves Critical/Important within 7 days)
resource "aws_ssm_patch_baseline" "amazon_linux" {
  name             = "${var.environment}-fedramp-amazon-linux-baseline"
  description      = "FedRAMP SI-2 Compliant Patch Baseline for Amazon Linux"
  operating_system = "AMAZON_LINUX_2023"

  approval_rule {
    approve_after_days = 7
    compliance_level   = "CRITICAL"

    patch_filter {
      key    = "CLASSIFICATION"
      values = ["Security", "Bugfix"]
    }

    patch_filter {
      key    = "SEVERITY"
      values = ["Critical", "Important"]
    }
  }

  approval_rule {
    approve_after_days = 30
    compliance_level   = "MEDIUM"

    patch_filter {
      key    = "SEVERITY"
      values = ["Medium", "Low"]
    }
  }
}

# Without this, instances in the patch group fall back to the AWS default baseline.
resource "aws_ssm_patch_group" "fedramp" {
  baseline_id = aws_ssm_patch_baseline.amazon_linux.id
  patch_group = "FedRAMPCompliance"
}

# IAM Role for Maintenance Window Execution
data "aws_iam_policy_document" "ssm_mw_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }

    # Confused-deputy guard: only Systems Manager acting for this account.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:ssm:*:${local.account_id}:*"]
    }
  }
}

resource "aws_iam_role" "ssm_maintenance_window" {
  name               = "${var.environment}-ssm-mw-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ssm_mw_assume.json
}

resource "aws_iam_role_policy_attachment" "ssm_mw_policy" {
  role       = aws_iam_role.ssm_maintenance_window.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AmazonSSMMaintenanceWindowRole"
}

# SSM Agent uploads Run Command output with the managed node's instance
# profile. Attach this policy to that profile's role.
data "aws_iam_policy_document" "patch_log_writer" {
  statement {
    sid       = "WritePatchOutput"
    effect    = "Allow"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.patch_logs.arn}/*"]
  }

  statement {
    sid       = "ReadBucketEncryption"
    effect    = "Allow"
    actions   = ["s3:GetEncryptionConfiguration"]
    resources = [aws_s3_bucket.patch_logs.arn]
  }

  statement {
    sid    = "EncryptPatchOutput"
    effect = "Allow"
    # Decrypt is for multipart uploads, which S3 uses for output over 5 MiB.
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [aws_kms_key.ssm.arn]
  }
}

resource "aws_iam_policy" "patch_log_writer" {
  name        = "${var.environment}-ssm-patch-log-writer"
  description = "Lets a managed node write patch output to the encrypted patch log bucket"
  policy      = data.aws_iam_policy_document.patch_log_writer.json
}

# Maintenance Window
resource "aws_ssm_maintenance_window" "weekly_patch" {
  name     = "${var.environment}-fedramp-weekly-patch-window"
  schedule = var.maintenance_window_cron
  duration = 3
  cutoff   = 1
}

# Target: Instances tagged with PatchGroup = FedRAMPCompliance
resource "aws_ssm_maintenance_window_target" "target" {
  window_id     = aws_ssm_maintenance_window.weekly_patch.id
  name          = "fedramp-compliant-ec2-targets"
  description   = "Targets all instances tagged for FedRAMP automated patch lifecycle"
  resource_type = "INSTANCE"

  targets {
    key    = "tag:PatchGroup"
    values = ["FedRAMPCompliance"]
  }
}

# Maintenance Window Task: Execute AWS-RunPatchBaseline
resource "aws_ssm_maintenance_window_task" "patch_task" {
  window_id        = aws_ssm_maintenance_window.weekly_patch.id
  task_type        = "RUN_COMMAND"
  task_arn         = "AWS-RunPatchBaseline"
  priority         = 1
  service_role_arn = aws_iam_role.ssm_maintenance_window.arn
  max_concurrency  = var.max_concurrency
  max_errors       = var.max_errors

  # Systems Manager rejects a role IAM created seconds ago with an
  # iam:PassRole error (seen in the live proof). The bucket's lifecycle
  # configuration takes about a minute, which is enough.
  # shortcut: ordering, not a guarantee; if a first apply still fails here, apply again.
  depends_on = [
    aws_iam_role_policy_attachment.ssm_mw_policy,
    aws_s3_bucket_lifecycle_configuration.patch_logs,
  ]

  targets {
    key    = "WindowTargetIds"
    values = [aws_ssm_maintenance_window_target.target.id]
  }

  task_invocation_parameters {
    run_command_parameters {
      output_s3_bucket     = aws_s3_bucket.patch_logs.id
      output_s3_key_prefix = "patch-outputs/"
      timeout_seconds      = 3600

      parameter {
        name   = "Operation"
        values = ["Install"]
      }
    }
  }
}
