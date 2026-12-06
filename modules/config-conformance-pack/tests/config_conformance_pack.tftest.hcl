# Plan-only tests. The real AWS provider renders policy JSON locally;
# dummy credentials plus overridden identity data keep it from calling AWS.

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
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
    region = "us-east-1"
  }
}

override_data {
  target = data.aws_partition.current
  values = {
    partition = "aws"
  }
}

run "recorder_is_created_and_switched_on" {
  command = plan

  assert {
    condition     = aws_config_configuration_recorder_status.this.is_enabled
    error_message = "The recorder must be switched on, not just created (CM-8, CA-7)."
  }

  assert {
    condition     = one(aws_config_configuration_recorder.this.recording_group).all_supported
    error_message = "The recorder must record every supported resource type."
  }

  assert {
    condition     = aws_s3_bucket.config[0].bucket == "aws-config-123456789012-us-east-1"
    error_message = "A blank config_bucket_name must default to aws-config-<account>-<region>."
  }
}

run "config_service_can_write_to_its_bucket" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.config_bucket[0].json).Statement :
      s.Effect == "Allow" && s.Action == "s3:PutObject" && s.Principal.Service == "config.amazonaws.com"
    ])
    error_message = "The bucket policy must let AWS Config deliver history and snapshots."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.config_bucket[0].json).Statement :
      s.Effect == "Deny" && s.Condition.Bool["aws:SecureTransport"] == "false"
    ])
    error_message = "The Config bucket must deny requests made without TLS."
  }
}

run "delivery_is_encrypted_with_a_rotating_cmk" {
  command = plan

  assert {
    condition     = aws_kms_key.config[0].enable_key_rotation
    error_message = "The Config CMK must rotate (SC-12)."
  }

  assert {
    condition     = one(one(aws_s3_bucket_server_side_encryption_configuration.config[0].rule).apply_server_side_encryption_by_default).sse_algorithm == "aws:kms"
    error_message = "The Config bucket must use SSE-KMS."
  }
}

run "no_conformance_pack_without_a_template" {
  command = plan

  assert {
    condition     = length(aws_config_conformance_pack.this) == 0
    error_message = "No conformance pack should be planned when no template is supplied."
  }
}

run "conformance_pack_from_s3" {
  command = plan

  variables {
    conformance_pack_template_s3_uri = "s3://my-templates/Operational-Best-Practices-for-FedRAMP-Moderate.yaml"
  }

  assert {
    condition     = aws_config_conformance_pack.this[0].template_s3_uri == "s3://my-templates/Operational-Best-Practices-for-FedRAMP-Moderate.yaml"
    error_message = "The conformance pack must use the supplied S3 template."
  }
}

run "rejects_both_template_sources" {
  command = plan

  variables {
    conformance_pack_template_body   = "Resources: {}"
    conformance_pack_template_s3_uri = "s3://my-templates/pack.yaml"
  }

  expect_failures = [aws_config_conformance_pack.this]
}

run "config_service_key_grant_uses_arn_like" {
  command = plan

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.config_kms[0].json).Statement : s if s.Sid == "AllowConfigServiceEncrypt"]).Condition.ArnLike["aws:SourceArn"] == "arn:aws:config:us-east-1:123456789012:*"
    error_message = "The wildcard source ARN needs ArnLike; StringEquals never matches it."
  }
}

run "history_expires_after_a_year_by_default" {
  command = plan

  assert {
    condition = alltrue([
      for lc in [aws_s3_bucket_lifecycle_configuration.config[0], aws_s3_bucket_lifecycle_configuration.config_access_log[0]] :
      lc.rule[0].expiration[0].days == 365
    ])
    error_message = "Default retention must stay 365 days."
  }
}

run "retention_is_configurable" {
  command = plan

  variables {
    retention_days = 1096
  }

  assert {
    condition = alltrue([
      for lc in [aws_s3_bucket_lifecycle_configuration.config[0], aws_s3_bucket_lifecycle_configuration.config_access_log[0]] :
      lc.rule[0].expiration[0].days == 1096
    ])
    error_message = "retention_days must set the expiry on both buckets."
  }
}

run "rejects_retention_not_after_ia_transition" {
  command = plan

  variables {
    retention_days = 90
  }

  expect_failures = [var.retention_days]
}

run "creates_its_bucket_by_default" {
  command = plan

  assert {
    condition     = length(aws_s3_bucket.config) == 1 && length(aws_s3_bucket.config_access_log) == 1 && length(aws_kms_key.config) == 1 && aws_config_delivery_channel.this.s3_key_prefix == null
    error_message = "By default the module must create its buckets and CMK and deliver at the bucket root."
  }
}

run "existing_bucket_prefix_and_key" {
  command = plan

  variables {
    existing_bucket_name = "govcloud-org-logs-111111111111"
    s3_key_prefix        = "config"
    existing_kms_key_arn = "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = length(aws_s3_bucket.config) == 0 && length(aws_s3_bucket.config_access_log) == 0 && length(aws_s3_bucket_policy.config) == 0 && length(aws_kms_key.config) == 0
    error_message = "With an existing bucket and key, the module must create no bucket, bucket policy or key."
  }

  assert {
    condition = (
      aws_config_delivery_channel.this.s3_bucket_name == "govcloud-org-logs-111111111111" &&
      aws_config_delivery_channel.this.s3_key_prefix == "config" &&
      aws_config_delivery_channel.this.s3_kms_key_arn == "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    )
    error_message = "Config must deliver to the existing bucket and prefix with the existing key."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.config_delivery.json).Statement : s if s.Sid == "DeliverToConfigBucket"]).Resource == "arn:aws:s3:::govcloud-org-logs-111111111111/config/AWSLogs/123456789012/Config/*"
    error_message = "The recorder role may write only under the prefix's AWSLogs/<account>/Config/ path."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.config_delivery.json).Statement : s if s.Sid == "EncryptWithConfigKey"]).Resource == "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    error_message = "The recorder role must be granted the existing key."
  }

  assert {
    condition     = output.config_bucket_name == "govcloud-org-logs-111111111111" && output.kms_key_arn == "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
    error_message = "Outputs must report the existing bucket and key."
  }
}

run "daily_recording_with_excluded_types" {
  command = plan

  variables {
    recording_frequency     = "DAILY"
    excluded_resource_types = ["AWS::Config::ResourceCompliance", "AWS::EC2::NetworkInterface"]
  }

  assert {
    condition     = aws_config_configuration_recorder.this.recording_mode[0].recording_frequency == "DAILY"
    error_message = "recording_frequency must set the recorder's recording mode."
  }

  assert {
    condition = (
      !aws_config_configuration_recorder.this.recording_group[0].all_supported &&
      !aws_config_configuration_recorder.this.recording_group[0].include_global_resource_types &&
      aws_config_configuration_recorder.this.recording_group[0].recording_strategy[0].use_only == "EXCLUSION_BY_RESOURCE_TYPES" &&
      toset(aws_config_configuration_recorder.this.recording_group[0].exclusion_by_resource_types[0].resource_types) == toset(["AWS::Config::ResourceCompliance", "AWS::EC2::NetworkInterface"])
    )
    error_message = "Excluded types must switch the recorder to the exclusion strategy and skip exactly those types."
  }
}

run "rejects_existing_and_new_bucket_names_together" {
  command = plan

  variables {
    existing_bucket_name = "govcloud-org-logs-111111111111"
    config_bucket_name   = "my-config-bucket"
  }

  expect_failures = [var.existing_bucket_name]
}

run "rejects_prefix_with_slashes" {
  command = plan

  variables {
    s3_key_prefix = "config/"
  }

  expect_failures = [var.s3_key_prefix]
}

run "rejects_unknown_recording_frequency" {
  command = plan

  variables {
    recording_frequency = "HOURLY"
  }

  expect_failures = [var.recording_frequency]
}

run "continuous_recording_can_be_set_explicitly" {
  command = plan

  variables {
    recording_frequency = "CONTINUOUS"
  }

  assert {
    condition     = aws_config_configuration_recorder.this.recording_mode[0].recording_frequency == "CONTINUOUS"
    error_message = "recording_frequency = CONTINUOUS must set the recording mode."
  }
}

run "nested_literal_prefix_scopes_the_delivery_grant" {
  command = plan

  variables {
    s3_key_prefix = "org/config"
    # A known key ARN keeps the delivery policy JSON known at plan time.
    existing_kms_key_arn = "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.config_delivery.json).Statement : s if s.Sid == "DeliverToConfigBucket"]).Resource == "arn:aws:s3:::aws-config-123456789012-us-east-1/org/config/AWSLogs/123456789012/Config/*"
    error_message = "The recorder role may write only under the literal prefix's AWSLogs/<account>/Config/ path."
  }
}

run "rejects_wildcards_in_prefix" {
  command = plan

  variables {
    s3_key_prefix = "team-*"
  }

  expect_failures = [var.s3_key_prefix]
}

run "rejects_question_mark_in_prefix" {
  command = plan

  variables {
    s3_key_prefix = "team-?"
  }

  expect_failures = [var.s3_key_prefix]
}

run "govcloud_arns_use_the_aws_us_gov_partition" {
  command = plan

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

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.config_kms[0].json).Statement : s if s.Sid == "AllowConfigServiceEncrypt"]).Condition.ArnLike["aws:SourceArn"] == "arn:aws-us-gov:config:us-gov-west-1:123456789012:*"
    error_message = "The Config key grant must use the aws-us-gov partition and region in GovCloud."
  }

  assert {
    condition     = aws_iam_role_policy_attachment.config_recorder_managed.policy_arn == "arn:aws-us-gov:iam::aws:policy/service-role/AWS_ConfigRole"
    error_message = "The AWS_ConfigRole managed policy ARN must use the aws-us-gov partition."
  }

  assert {
    condition     = aws_s3_bucket.config[0].bucket == "aws-config-123456789012-us-gov-west-1"
    error_message = "The default bucket name must use the GovCloud region."
  }
}

run "kms_key_deletion_window_is_configurable" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.config[0].deletion_window_in_days == 7
    error_message = "kms_key_deletion_window_in_days must set the deletion window of every module KMS key."
  }
}

run "rejects_fractional_kms_key_deletion_window" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7.5
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}
