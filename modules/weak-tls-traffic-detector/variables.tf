variable "cloudtrail_log_group_name" {
  type        = string
  description = "Name of the CloudWatch Logs log group receiving CloudTrail management events (the log_group_name output of modules/org-cloudtrail). It must be in the account and region this module is deployed in."

  validation {
    condition     = can(regex("^[.\\-_/#A-Za-z0-9]+$", var.cloudtrail_log_group_name))
    error_message = "cloudtrail_log_group_name must be a log group name (letters, digits and . - _ / #), not an ARN or a pattern."
  }
}

variable "enabled" {
  type        = bool
  description = <<-EOT
    Run the detector on its schedule. Default false: everything is created
    but the EventBridge rule is DISABLED, so nothing is queried and nothing
    is imported. Security Hub must be enabled in the account and region
    before turning it on, or every run fails.
  EOT
  default     = false
}

variable "name_prefix" {
  type        = string
  description = "Prefix used for naming all resources created by this module."
  default     = "weak-tls-traffic-detector"
}

variable "notification_email" {
  type        = string
  description = "Optional email address to subscribe to the failure-alarm SNS topic. Findings go to Security Hub, not email. Leave empty to skip."
  default     = ""
}

variable "schedule_expression" {
  type        = string
  description = "EventBridge schedule expression controlling how often the detector runs. Keep the interval shorter than query_window_hours so consecutive windows overlap."
  default     = "rate(1 day)"
}

variable "query_window_hours" {
  type        = number
  description = <<-EOT
    How far back each run looks. The default 25 hours overlaps a daily
    schedule by an hour, covering CloudTrail and ELB delivery delays.
    Findings have stable IDs, so the overlap updates findings instead of
    duplicating them. A longer window scans more log data per run.
  EOT
  default     = 25

  validation {
    condition     = var.query_window_hours >= 1 && var.query_window_hours <= 168 && floor(var.query_window_hours) == var.query_window_hours
    error_message = "query_window_hours must be a whole number of hours from 1 to 168."
  }
}

variable "elb_log_bucket" {
  type        = string
  description = <<-EOT
    Optional S3 bucket receiving ALB connection logs and/or NLB access logs
    for load balancers in this account and region. Leave empty to read
    CloudTrail only. ALB access logs are not read: they do not record the
    key exchange group. The Lambda gets read-only access to the
    AWSLogs/<account>/elasticloadbalancing/<region>/ folders under each
    elb_log_prefixes entry, nothing else in the bucket.
  EOT
  default     = ""

  validation {
    condition     = var.elb_log_bucket == "" || can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.elb_log_bucket))
    error_message = "elb_log_bucket must be a valid S3 bucket name without dots (S3 FIPS endpoints are virtual-hosted and do not support dotted bucket names), not an ARN or URL."
  }
}

variable "elb_log_prefixes" {
  type        = list(string)
  description = "Prefixes set on the load balancers' connection_logs / access_logs attributes, in front of AWSLogs/. [\"\"] means the logs are at the bucket root. List every prefix in use when ALB connection logs and NLB access logs go to different prefixes."
  default     = [""]

  validation {
    condition     = length(var.elb_log_prefixes) >= 1 && alltrue([for p in var.elb_log_prefixes : !strcontains(p, "*") && !strcontains(p, "AWSLogs") && !can(regex("\\s", p))])
    error_message = "elb_log_prefixes needs at least one entry, each without \"*\", whitespace or the AWSLogs/ part, which the module adds."
  }
}

variable "max_elb_log_objects" {
  type        = number
  description = "Fail the run rather than read more ELB log objects than this in one window (each load balancer node writes one every 5 minutes). Past a few thousand objects a day, query the logs with Athena instead."
  default     = 5000

  validation {
    condition     = var.max_elb_log_objects >= 1 && floor(var.max_elb_log_objects) == var.max_elb_log_objects
    error_message = "max_elb_log_objects must be a whole number, at least 1."
  }
}

variable "code_signing_config_arn" {
  type        = string
  description = "Optional ARN of an existing aws_lambda_code_signing_config to enforce on this function. Leave null to skip."
  default     = null
}

variable "use_fips_endpoint" {
  type        = bool
  description = <<-EOT
    Make the Lambda's AWS SDK calls through FIPS 140 validated endpoints
    (sets AWS_USE_FIPS_ENDPOINT). Default true, matching the provider
    setting in this library's root configurations. FIPS endpoints for
    CloudWatch Logs and Security Hub exist only in US commercial regions and
    GovCloud, so set it false elsewhere.
  EOT
  default     = true
}

variable "reserved_concurrent_executions" {
  type        = number
  description = <<-EOT
    Concurrency reserved for the Lambda. Set -1 to reserve none: accounts at
    the 10-execution quota floor (new and sandbox accounts) reject any
    reservation. 0 is rejected because it throttles every run.
  EOT
  default     = 2

  validation {
    condition     = var.reserved_concurrent_executions == -1 || var.reserved_concurrent_executions >= 1
    error_message = "reserved_concurrent_executions must be -1 (unreserved) or at least 1; 0 would throttle every run."
  }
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
