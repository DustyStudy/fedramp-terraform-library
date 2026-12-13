# Plan-only tests. The real AWS provider renders policy JSON locally;
# dummy credentials plus overridden identity data keep it from calling AWS.

provider "aws" {
  region                      = "us-gov-west-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

override_data {
  target = data.aws_caller_identity.current
  values = {
    account_id = "123456789012"
  }
}

override_data {
  target = data.aws_region.current
  values = {
    region = "us-gov-west-1"
  }
}

override_data {
  target = data.aws_partition.current
  values = {
    partition = "aws-us-gov"
  }
}

variables {
  organization_id = "o-abcdef1234"
}

run "trail_covers_the_whole_organization" {
  command = plan

  assert {
    condition     = aws_cloudtrail.org.is_organization_trail && aws_cloudtrail.org.is_multi_region_trail && aws_cloudtrail.org.include_global_service_events
    error_message = "The trail must be an organization trail covering every region and global service events (AU-2, AU-12)."
  }

  assert {
    condition     = aws_cloudtrail.org.enable_log_file_validation
    error_message = "Log file validation must be on so tampering is detectable (AU-9)."
  }
}

run "logs_are_encrypted_with_a_rotating_cmk" {
  command = plan

  assert {
    condition     = aws_kms_key.cloudtrail[0].enable_key_rotation
    error_message = "The CloudTrail CMK must rotate (SC-12)."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.trail[0].rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "The trail bucket must use SSE-KMS, not SSE-S3."
  }
}

run "buckets_block_public_access_and_version" {
  command = plan

  assert {
    condition = alltrue([
      for b in [aws_s3_bucket_public_access_block.trail[0], aws_s3_bucket_public_access_block.trail_access_log[0]] :
      b.block_public_acls && b.block_public_policy && b.ignore_public_acls && b.restrict_public_buckets
    ])
    error_message = "Both log buckets must block every form of public access."
  }

  assert {
    condition     = one(aws_s3_bucket_versioning.trail[0].versioning_configuration).status == "Enabled"
    error_message = "The trail bucket must be versioned so deleted logs are recoverable."
  }
}

run "bucket_policy_prevents_confused_deputy_and_plain_http" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.s3_cloudtrail_policy[0].json).Statement :
      s.Condition.StringEquals["aws:SourceArn"] == "arn:aws-us-gov:cloudtrail:us-gov-west-1:123456789012:trail/org-security-trail"
      if s.Effect == "Allow"
    ])
    error_message = "Every CloudTrail grant on the bucket must be pinned to this trail's ARN."
  }

  assert {
    condition = length([
      for s in jsondecode(data.aws_iam_policy_document.s3_cloudtrail_policy[0].json).Statement : s if s.Effect == "Allow"
    ]) >= 2
    error_message = "The bucket policy must keep CloudTrail's ACL check and log write grants."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.s3_cloudtrail_policy[0].json).Statement :
      s.Effect == "Deny" && s.Condition.Bool["aws:SecureTransport"] == "false"
    ])
    error_message = "The trail bucket must deny requests made without TLS."
  }
}

run "arns_use_the_current_partition" {
  command = plan

  assert {
    condition     = strcontains(data.aws_iam_policy_document.cloudtrail_kms[0].json, "arn:aws-us-gov:iam::123456789012:root")
    error_message = "ARNs must use the GovCloud partition when deployed there, not a hardcoded arn:aws."
  }
}

run "rejects_dotted_trail_names" {
  command = plan

  variables {
    trail_name = "org.trail"
  }

  expect_failures = [var.trail_name]
}

run "rejects_malformed_organization_id" {
  command = plan

  variables {
    organization_id = "123456789012"
  }

  expect_failures = [var.organization_id]
}

run "expired_logs_are_deleted_not_kept_as_old_versions" {
  command = plan

  assert {
    condition = alltrue([
      for lc in [aws_s3_bucket_lifecycle_configuration.trail[0], aws_s3_bucket_lifecycle_configuration.trail_access_log[0]] :
      anytrue([for r in lc.rule : length(r.noncurrent_version_expiration) > 0 && r.noncurrent_version_expiration[0].noncurrent_days == 30])
    ])
    error_message = "Both buckets are versioned, so they must expire noncurrent versions too or logs are kept forever."
  }
}

run "object_lock_is_off_by_default_and_data_events_on" {
  command = plan

  assert {
    condition     = length(aws_s3_bucket_object_lock_configuration.trail) == 0
    error_message = "Object Lock can't be undone, so it must be opt-in."
  }

  assert {
    condition     = length(aws_cloudtrail.org.event_selector[0].data_resource) == 1
    error_message = "S3 data events must stay on by default (AU-2, AU-12)."
  }
}

run "object_lock_and_management_only_logging" {
  command = plan

  variables {
    object_lock_retention_days = 365
    object_lock_mode           = "COMPLIANCE"
    log_s3_data_events         = false
  }

  assert {
    condition = (
      aws_s3_bucket_object_lock_configuration.trail[0].rule[0].default_retention[0].mode == "COMPLIANCE" &&
      aws_s3_bucket_object_lock_configuration.trail[0].rule[0].default_retention[0].days == 365
    )
    error_message = "Object Lock must use the requested mode and retention."
  }

  assert {
    condition     = length(aws_cloudtrail.org.event_selector[0].data_resource) == 0
    error_message = "log_s3_data_events = false must drop the S3 data-event selector."
  }
}

run "rejects_object_lock_longer_than_retention" {
  command = plan

  variables {
    object_lock_retention_days = 3000
  }

  expect_failures = [aws_s3_bucket_object_lock_configuration.trail]
}

run "rejects_s3_retention_not_after_glacier_transition" {
  command = plan

  variables {
    s3_log_retention_days = 365
  }

  expect_failures = [var.s3_log_retention_days]
}

run "rejects_log_retention_cloudwatch_does_not_accept" {
  command = plan

  variables {
    log_retention_days = 100
  }

  expect_failures = [var.log_retention_days]
}

run "accepts_multi_year_retention" {
  command = plan

  variables {
    log_retention_days    = 1096
    s3_log_retention_days = 366
  }

  assert {
    condition     = aws_cloudwatch_log_group.trail[0].retention_in_days == 1096
    error_message = "A valid CloudWatch Logs retention must be accepted."
  }
}

run "key_policy_pins_cloudtrail_to_this_trail_only" {
  command = plan

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.cloudtrail_kms[0].json).Statement : s if s.Sid == "AllowCloudTrailEncrypt"]).Condition == { StringEquals = { "aws:SourceArn" = "arn:aws-us-gov:cloudtrail:us-gov-west-1:123456789012:trail/org-security-trail" } }
    error_message = "CloudTrail's use of the key must be conditioned on aws:SourceArn only, the key CloudTrail documents for KMS calls."
  }
}

run "creates_its_own_bucket_key_log_group_and_topic_by_default" {
  command = plan

  assert {
    condition     = length(aws_s3_bucket.trail) == 1 && length(aws_s3_bucket.trail_access_log) == 1 && length(aws_kms_key.cloudtrail) == 1
    error_message = "By default the module must create the trail bucket, access log bucket and CMK."
  }

  assert {
    condition     = length(aws_cloudwatch_log_group.trail) == 1 && length(aws_iam_role.cloudtrail_to_cloudwatch) == 1 && length(aws_sns_topic.cloudtrail_alerts) == 1
    error_message = "CloudWatch Logs delivery and the SNS topic must stay on by default."
  }

  assert {
    condition     = aws_cloudtrail.org.s3_key_prefix == null
    error_message = "The trail must write at the bucket root by default."
  }
}

run "existing_bucket_and_key_with_no_extras" {
  command = plan

  variables {
    existing_bucket_name     = "govcloud-org-logs-111111111111"
    existing_kms_key_arn     = "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    s3_key_prefix            = "cloudtrail"
    enable_cloudwatch_logs   = false
    enable_sns_notifications = false
    log_s3_data_events       = false
  }

  assert {
    condition     = length(aws_s3_bucket.trail) == 0 && length(aws_s3_bucket.trail_access_log) == 0 && length(aws_s3_bucket_policy.trail) == 0 && length(aws_kms_key.cloudtrail) == 0
    error_message = "With an existing bucket and key, the module must create no bucket, bucket policy or key."
  }

  assert {
    condition = (
      aws_cloudtrail.org.s3_bucket_name == "govcloud-org-logs-111111111111" &&
      aws_cloudtrail.org.s3_key_prefix == "cloudtrail" &&
      aws_cloudtrail.org.kms_key_id == "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    )
    error_message = "The trail must deliver to the existing bucket and prefix, encrypted with the existing key."
  }

  assert {
    condition     = aws_cloudtrail.org.cloud_watch_logs_group_arn == null && aws_cloudtrail.org.cloud_watch_logs_role_arn == null && aws_cloudtrail.org.sns_topic_name == null
    error_message = "With CloudWatch Logs and SNS off, the trail must reference neither."
  }

  assert {
    condition     = length(aws_cloudwatch_log_group.trail) == 0 && length(aws_iam_role.cloudtrail_to_cloudwatch) == 0 && length(aws_sns_topic.cloudtrail_alerts) == 0
    error_message = "With CloudWatch Logs and SNS off, no log group, role or topic may be created."
  }

  assert {
    condition     = aws_cloudtrail.org.is_organization_trail && aws_cloudtrail.org.enable_log_file_validation
    error_message = "The trail must stay an organization trail with log file validation (AU-9)."
  }

  assert {
    condition     = output.log_bucket_name == "govcloud-org-logs-111111111111" && output.access_log_bucket_name == null && output.log_group_name == null && output.sns_topic_arn == null
    error_message = "Outputs must report the existing bucket and null for what was not created."
  }
}

run "existing_key_encrypts_the_module_bucket_and_log_group" {
  command = plan

  variables {
    existing_kms_key_arn = "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.trail[0].rule).apply_server_side_encryption_by_default).kms_master_key_id == "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    error_message = "The module's bucket must use the existing key for SSE-KMS."
  }

  assert {
    condition     = aws_cloudwatch_log_group.trail[0].kms_key_id == "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555" && output.kms_key_arn == "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    error_message = "The log group and output must use the existing key."
  }
}

run "rejects_object_lock_on_an_existing_bucket" {
  command = plan

  variables {
    existing_bucket_name       = "govcloud-org-logs-111111111111"
    object_lock_retention_days = 365
  }

  expect_failures = [var.existing_bucket_name]
}

run "rejects_a_key_alias_as_existing_key" {
  command = plan

  variables {
    existing_kms_key_arn = "arn:aws-us-gov:kms:us-gov-west-1:111111111111:alias/govcloud-org-logs"
  }

  expect_failures = [var.existing_kms_key_arn]
}

run "rejects_dotted_existing_bucket_names" {
  command = plan

  variables {
    existing_bucket_name = "org.logs"
  }

  expect_failures = [var.existing_bucket_name]
}

run "accepts_a_200_character_prefix" {
  command = plan

  variables {
    s3_key_prefix = join("", [for i in range(200) : "a"])
  }
}

run "rejects_a_201_character_prefix" {
  command = plan

  variables {
    s3_key_prefix = join("", [for i in range(201) : "a"])
  }

  expect_failures = [var.s3_key_prefix]
}

run "kms_key_deletion_window_follows_variable" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.cloudtrail[0].deletion_window_in_days == 7
    error_message = "The module's KMS key must use kms_key_deletion_window_in_days."
  }
}

run "fractional_kms_key_deletion_window_is_rejected" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7.5
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}

run "cloudwatch_role_trusts_only_this_trail" {
  command = plan

  assert {
    condition = (
      jsondecode(data.aws_iam_policy_document.cloudtrail_to_cloudwatch_assume[0].json).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "123456789012" &&
      jsondecode(data.aws_iam_policy_document.cloudtrail_to_cloudwatch_assume[0].json).Statement[0].Condition.StringEquals["aws:SourceArn"] == "arn:aws-us-gov:cloudtrail:us-gov-west-1:123456789012:trail/${var.trail_name}"
    )
    error_message = "The CloudTrail-to-CloudWatch role must only be assumable for this account's trail (confused deputy)."
  }

  assert {
    condition     = aws_s3_bucket.trail[0].tags["fedramp:security"] == "true" && aws_kms_key.cloudtrail[0].tags["fedramp:security"] == "true"
    error_message = "The trail bucket and log key must carry the fedramp:security tag."
  }
}
