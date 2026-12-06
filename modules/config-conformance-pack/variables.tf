variable "config_bucket_name" {
  type        = string
  default     = ""
  description = "Name for the S3 bucket storing AWS Config snapshots and history. Leave blank to use aws-config-<account>-<region>."

  validation {
    condition     = !can(regex("\\.", var.config_bucket_name))
    error_message = "config_bucket_name must not contain dots: S3 FIPS endpoints are virtual-hosted and do not support dotted bucket names."
  }
}

variable "include_global_resource_types" {
  type        = bool
  default     = true
  description = "Record global resources such as IAM users and roles. When deploying to several regions, set true in one region only, or each region records duplicates."
}

variable "snapshot_delivery_frequency" {
  type        = string
  default     = "TwentyFour_Hours"
  description = "How often Config delivers configuration snapshots to S3."

  validation {
    condition     = contains(["One_Hour", "Three_Hours", "Six_Hours", "Twelve_Hours", "TwentyFour_Hours"], var.snapshot_delivery_frequency)
    error_message = "snapshot_delivery_frequency must be One_Hour, Three_Hours, Six_Hours, Twelve_Hours, or TwentyFour_Hours."
  }
}

variable "conformance_pack_name" {
  type        = string
  default     = "fedramp-moderate-pack"
  description = "Name of the conformance pack, when one is deployed."
}

variable "conformance_pack_template_body" {
  type        = string
  default     = null
  description = <<-EOT
    YAML body of the conformance pack to deploy (at most 51,200 bytes). For
    larger templates use conformance_pack_template_s3_uri. Leave both null
    to enable Config without a conformance pack.
  EOT
}

variable "conformance_pack_template_s3_uri" {
  type        = string
  default     = null
  description = <<-EOT
    S3 URI (s3://bucket/key) of the conformance pack template, for example
    a reviewed copy of Operational-Best-Practices-for-FedRAMP-Moderate.yaml
    from https://github.com/awslabs/aws-config-rules/tree/master/aws-config-conformance-packs.
  EOT

  validation {
    condition     = var.conformance_pack_template_s3_uri == null || can(regex("^s3://[^/]+/.+", var.conformance_pack_template_s3_uri))
    error_message = "conformance_pack_template_s3_uri must look like s3://bucket/key."
  }
}

variable "retention_days" {
  type        = number
  default     = 365
  description = <<-EOT
    Days to keep Config history and snapshots in S3 (and the bucket's access
    logs) before they expire. High baseline commonly expects 3+ years:
    confirm against your SSP. Must be more than 90, when objects move to
    Standard-IA.
  EOT

  validation {
    condition     = var.retention_days > 90
    error_message = "retention_days must be greater than 90: objects move to Standard-IA at day 90 and S3 rejects an expiration that is not later than the transition."
  }
}

variable "existing_bucket_name" {
  type        = string
  default     = null
  description = <<-EOT
    Name of an existing S3 bucket (for example a central log-archive bucket
    in another account) for Config delivery. The module then creates no
    Config bucket and no access log bucket. That bucket's policy must let
    config.amazonaws.com (or this account's recorder role) run
    s3:GetBucketAcl, s3:ListBucket and s3:PutObject under
    [s3_key_prefix/]AWSLogs/<account>/Config/ and deny non-TLS requests.
    null (the default) creates the buckets. Don't set config_bucket_name
    with it.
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
    condition     = var.existing_bucket_name == null || var.config_bucket_name == ""
    error_message = "Set existing_bucket_name or config_bucket_name, not both."
  }
}

variable "s3_key_prefix" {
  type        = string
  default     = null
  description = "Prefix Config writes under in the bucket, for example \"config\" in a shared log-archive bucket. null (the default) writes at the bucket root."

  validation {
    condition     = var.s3_key_prefix == null || (can(regex("^[^/].*[^/]$|^[^/]$", var.s3_key_prefix)) && !can(regex("[*?]", var.s3_key_prefix)))
    error_message = "s3_key_prefix must not start or end with a slash or contain * or ? (it is used in IAM and bucket policy ARNs)."
  }
}

variable "existing_kms_key_arn" {
  type        = string
  default     = null
  description = <<-EOT
    ARN of an existing customer-managed KMS key (key/..., not an alias) for
    Config delivery. The module then creates no key. Its key policy must let
    config.amazonaws.com (or this account's recorder role) use it for
    kms:GenerateDataKey and kms:Decrypt. null (the default) creates a
    rotating CMK.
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

variable "recording_frequency" {
  type        = string
  default     = null
  description = "How often the recorder records changes: CONTINUOUS (every change) or DAILY (one configuration item per changed resource per day; cheaper for low-change accounts). null (the default) leaves the recording mode as it is, which is CONTINUOUS for a new recorder."

  validation {
    condition     = var.recording_frequency == null ? true : contains(["CONTINUOUS", "DAILY"], var.recording_frequency)
    error_message = "recording_frequency must be CONTINUOUS, DAILY or null."
  }
}

variable "excluded_resource_types" {
  type        = list(string)
  default     = []
  description = <<-EOT
    Resource types the recorder skips, for example high-churn types such as
    AWS::Config::ResourceCompliance and AWS::EC2::NetworkInterface. Empty
    (the default) records every supported type. With exclusions,
    include_global_resource_types is ignored and global types (IAM) are
    recorded in every region unless excluded too: list them in all but one
    region.
  EOT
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
