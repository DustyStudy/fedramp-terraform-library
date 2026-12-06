# tflint-ignore: terraform_unused_declarations
variable "organization_id" {
  type        = string
  description = "AWS Organizations ID (e.g. o-xxxxxxxxxx). No longer used: the trail's KMS key policy is pinned to the trail ARN instead. Kept so existing callers do not break; will be removed in the next major version."

  validation {
    condition     = can(regex("^o-[a-z0-9]{10,32}$", var.organization_id))
    error_message = "organization_id must match the AWS Organizations ID format, e.g. o-xxxxxxxxxx."
  }
}

variable "trail_name" {
  type        = string
  default     = "org-security-trail"
  description = "Name for the organization trail."

  validation {
    condition     = !can(regex("\\.", var.trail_name))
    error_message = "trail_name must not contain dots: S3 FIPS endpoints are virtual-hosted and do not support dotted bucket names."
  }
}

variable "log_retention_days" {
  type        = number
  default     = 365
  description = <<-EOT
    CloudWatch Logs retention. Moderate baseline typically expects >= 90
    days readily available plus 1 year total; High baseline commonly
    expects 3+ years total retention — confirm against your SSP. Must be a
    value CloudWatch Logs accepts; 0 keeps logs forever.
  EOT

  validation {
    condition     = contains([0, 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be one of the values CloudWatch Logs accepts: 0 (never expire), 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653."
  }
}

variable "s3_log_retention_days" {
  type        = number
  default     = 2555
  description = "S3 lifecycle retention in days for the long-term log archive (default ~7 years). Must be more than 365: logs move to Glacier at day 365 and S3 rejects an expiration that is not later. Adjust to your organization's records retention schedule."

  validation {
    condition     = var.s3_log_retention_days > 365
    error_message = "s3_log_retention_days must be greater than 365: logs move to Glacier at day 365 and S3 rejects an expiration that is not later than the transition."
  }
}

variable "object_lock_retention_days" {
  type        = number
  default     = null
  description = <<-EOT
    Turn on S3 Object Lock for the trail bucket with this default retention,
    so no one can delete or overwrite a log file before it ends (AU-9). Null
    (the default) leaves Object Lock off. Must not exceed
    s3_log_retention_days. Object Lock can't be turned off once enabled.
  EOT

  validation {
    condition     = var.object_lock_retention_days == null || try(var.object_lock_retention_days >= 1, false)
    error_message = "object_lock_retention_days must be at least 1, or null to leave Object Lock off."
  }
}

variable "object_lock_mode" {
  type        = string
  default     = "GOVERNANCE"
  description = "GOVERNANCE lets principals with s3:BypassGovernanceRetention remove a lock; COMPLIANCE lets no one, including root, until retention ends."

  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "log_s3_data_events" {
  type        = bool
  default     = true
  description = <<-EOT
    Record S3 object-level (data) events for every bucket in the
    organization (AU-2, AU-12). This can cost a lot in busy accounts; set
    false to log management events only and add targeted data events in a
    separate trail.
  EOT
}

variable "existing_bucket_name" {
  type        = string
  default     = null
  description = <<-EOT
    Name of an existing S3 bucket (for example a central log-archive bucket
    in another account) to deliver the trail to. The module then creates no
    trail bucket and no access log bucket. That bucket's policy must already
    let cloudtrail.amazonaws.com run s3:GetBucketAcl and s3:PutObject for
    this trail (pin aws:SourceArn) and deny non-TLS requests, and the bucket
    must keep its own versioning, access logging and lifecycle rules. null
    (the default) creates the buckets.
    Set it on a new deployment. On an existing one, switching makes
    Terraform delete what the module created before, and a KMS key pending
    deletion can no longer decrypt the logs it protected: first take the
    old resources out of this module's state (a removed block with
    destroy = false) and manage or migrate them elsewhere.
  EOT

  validation {
    condition     = var.existing_bucket_name == null || can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.existing_bucket_name))
    error_message = "existing_bucket_name must be a valid S3 bucket name without dots (S3 FIPS endpoints are virtual-hosted and do not support dotted bucket names)."
  }

  validation {
    condition     = var.existing_bucket_name == null || var.object_lock_retention_days == null
    error_message = "object_lock_retention_days applies only to a bucket this module creates. Set Object Lock where the existing bucket is managed."
  }
}

variable "existing_kms_key_arn" {
  type        = string
  default     = null
  description = <<-EOT
    ARN of an existing customer-managed KMS key (key/..., not an alias) to
    encrypt the trail, and the CloudWatch log group and SNS topic when those
    are on. The module then creates no key. Its key policy must let
    cloudtrail.amazonaws.com use it for this trail (aws:SourceArn), and the
    regional CloudWatch Logs service when enable_cloudwatch_logs is true.
    null (the default) creates a rotating CMK.
    Set it on a new deployment. On an existing one, switching makes
    Terraform delete what the module created before, and a KMS key pending
    deletion can no longer decrypt the logs it protected: first take the
    old resources out of this module's state (a removed block with
    destroy = false) and manage or migrate them elsewhere.
  EOT

  validation {
    condition     = var.existing_kms_key_arn == null || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/.+$", var.existing_kms_key_arn))
    error_message = "existing_kms_key_arn must be a KMS key ARN (arn:<partition>:kms:<region>:<account>:key/<id>), not an alias."
  }
}

variable "s3_key_prefix" {
  type        = string
  default     = null
  description = "Prefix CloudTrail writes under in the bucket, for example \"cloudtrail\" in a shared log-archive bucket. null (the default) writes at the bucket root."

  validation {
    condition     = var.s3_key_prefix == null ? true : length(var.s3_key_prefix) <= 200
    error_message = "s3_key_prefix must be at most 200 characters (CloudTrail's limit)."
  }
}

variable "enable_cloudwatch_logs" {
  type        = bool
  default     = true
  description = <<-EOT
    Also deliver the trail to a CloudWatch Logs group, with the IAM role
    CloudTrail uses for it. This bills log ingestion and storage: set false
    in a low-cost org that reviews logs from S3 only. Turning it off on an
    existing deployment deletes the log group. moderate/logging-monitoring
    needs this group.
  EOT
}

variable "enable_sns_notifications" {
  type        = bool
  default     = true
  description = "Create the SNS topic CloudTrail notifies on each log file delivery. Set false when nothing subscribes to it."
}

variable "kms_key_deletion_window_in_days" {
  description = "Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates."
  type        = number
  default     = 30
  validation {
    condition     = var.kms_key_deletion_window_in_days >= 7 && var.kms_key_deletion_window_in_days <= 30 && floor(var.kms_key_deletion_window_in_days) == var.kms_key_deletion_window_in_days
    error_message = "kms_key_deletion_window_in_days must be a whole number between 7 and 30."
  }
}
