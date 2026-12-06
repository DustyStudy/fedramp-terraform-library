# Plan-only tests. Dummy credentials plus overridden identity data keep the
# real AWS provider from calling AWS. The archive provider zips the Lambda
# locally.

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
  target = data.aws_partition.current
  values = {
    partition = "aws"
  }
}

# Known ARNs at plan time, so assertions can read the IAM policy and the
# Lambda environment, which reference these resources.
override_resource {
  target          = aws_sns_topic.audit
  override_during = plan
  values = {
    arn = "arn:aws:sns:us-east-1:123456789012:report"
  }
}

override_resource {
  target          = aws_sqs_queue.dlq
  override_during = plan
  values = {
    arn = "arn:aws:sqs:us-east-1:123456789012:dlq"
  }
}

override_resource {
  target          = aws_kms_key.log_encryption
  override_during = plan
  values = {
    arn = "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
  }
}

run "single_account_by_default" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : !contains(s.Action, "sts:AssumeRole")
    ])
    error_message = "Without member_role_name the Lambda must not be able to assume any role."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.MEMBER_ROLE_NAME == ""
    error_message = "The Lambda must scan only its own account by default."
  }
}

run "role_is_detective_only" {
  command = plan

  variables {
    member_role_name = "audit-read"
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : [
        for a in s.Action : can(regex("^(iam|lambda|ram|organizations):(List|Get)", a)) || contains([
          "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents", "sns:Publish", "sqs:SendMessage",
          "kms:Decrypt", "kms:GenerateDataKey*", "xray:PutTraceSegments", "xray:PutTelemetryRecords", "sts:AssumeRole",
        ], a)
      ]
    ]))
    error_message = "The auditor is detective only: it may read IAM, Lambda, RAM and Organizations, never change them."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement :
      s.Resource == "arn:aws:iam::*:role/audit-read" if contains(s.Action, "sts:AssumeRole")
    ])
    error_message = "sts:AssumeRole must be scoped to the member role name."
  }

  assert {
    condition = alltrue([
      for a in jsondecode(output.member_role_policy_json).Statement[0].Action :
      can(regex("^(iam|lambda|ram):(List|Get)", a))
    ])
    error_message = "The member-account policy must be read-only."
  }
}

run "settings_reach_the_lambda" {
  command = plan

  variables {
    member_role_name    = "audit-read"
    regions             = ["us-east-1", "us-west-2"]
    trusted_account_ids = ["111122223333"]
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.REGIONS == "us-east-1,us-west-2"
    error_message = "regions must reach the Lambda."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.TRUSTED_ACCOUNT_IDS == "111122223333"
    error_message = "trusted_account_ids must reach the Lambda."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.AWS_USE_FIPS_ENDPOINT == "true"
    error_message = "The Lambda's SDK calls must use FIPS endpoints by default."
  }
}

run "runs_daily_with_encrypted_logs" {
  command = plan

  assert {
    condition     = aws_cloudwatch_event_rule.schedule.schedule_expression == "rate(1 day)"
    error_message = "The audit must run daily by default."
  }

  assert {
    condition     = aws_cloudwatch_log_group.audit.retention_in_days == 365
    error_message = "Lambda logs must be kept for a year (AU-11)."
  }

  assert {
    condition     = aws_sns_topic.audit.kms_master_key_id == aws_kms_key.log_encryption.arn
    error_message = "The SNS topic must be encrypted with the module's customer-managed key."
  }
}

run "role_arn_is_rejected_as_member_role_name" {
  command = plan

  variables {
    member_role_name = "arn:aws:iam::123456789012:role/audit-read"
  }

  expect_failures = [var.member_role_name]
}

run "malformed_trusted_account_is_rejected" {
  command = plan

  variables {
    trusted_account_ids = ["1234"]
  }

  expect_failures = [var.trusted_account_ids]
}

run "exec_role_trust_limited_to_this_account" {
  command = plan

  assert {
    condition     = jsondecode(aws_iam_role.lambda_exec.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    error_message = "The Lambda execution role trust must carry an aws:SourceAccount condition for this account."
  }
}

run "zero_reserved_concurrency_is_rejected" {
  command = plan

  variables {
    reserved_concurrent_executions = 0
  }

  expect_failures = [var.reserved_concurrent_executions]
}

run "unreserved_concurrency_is_accepted" {
  command = plan

  variables {
    reserved_concurrent_executions = -1
  }

  assert {
    condition     = aws_lambda_function.audit.reserved_concurrent_executions == -1
    error_message = "-1 must leave the Lambda unreserved."
  }
}

run "failed_runs_alarm_and_are_not_retried" {
  command = plan

  assert {
    condition     = aws_lambda_function.audit.timeout == 900
    error_message = "The Lambda needs the full 15 minutes for a large organization."
  }

  assert {
    condition     = aws_lambda_function_event_invoke_config.audit.maximum_retry_attempts == 0
    error_message = "A failed scan must not be re-run by Lambda's async retries."
  }

  assert {
    condition = alltrue([
      for a in [aws_cloudwatch_metric_alarm.errors, aws_cloudwatch_metric_alarm.dlq] :
      a.alarm_actions == toset([aws_sns_topic.audit.arn])
    ])
    error_message = "Both failure alarms must notify the module's SNS topic."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.errors.metric_name == "Errors" && aws_cloudwatch_metric_alarm.dlq.metric_name == "ApproximateNumberOfMessagesVisible"
    error_message = "The alarms must watch Lambda Errors and the DLQ depth."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_sns_topic_policy.audit.policy).Statement :
      s.Principal.Service == "cloudwatch.amazonaws.com" && s.Action == "sns:Publish" && s.Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    ])
    error_message = "The topic policy must let only this account's CloudWatch alarms publish."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.log_encryption.policy).Statement :
      try(s.Principal.Service, "") == "cloudwatch.amazonaws.com" && try(s.Condition.StringEquals["aws:SourceAccount"], "") == "123456789012"
    ])
    error_message = "The CMK must let this account's CloudWatch alarms publish to the encrypted topic."
  }
}

run "govcloud_partition_and_region" {
  command = plan

  variables {
    member_role_name = "audit-read"
  }

  override_data {
    target = data.aws_partition.current
    values = {
      partition = "aws-us-gov"
    }
  }

  override_data {
    target = data.aws_region.current
    values = {
      region = "us-gov-west-1"
    }
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement :
      s.Resource == "arn:aws-us-gov:iam::*:role/audit-read" if contains(s.Action, "sts:AssumeRole")
    ])
    error_message = "In GovCloud sts:AssumeRole must target an aws-us-gov role ARN."
  }

  assert {
    condition     = jsondecode(aws_kms_key.log_encryption.policy).Statement[0].Principal.AWS == "arn:aws-us-gov:iam::123456789012:root"
    error_message = "In GovCloud the key policy must name the aws-us-gov account root."
  }

  assert {
    condition     = jsondecode(aws_kms_key.log_encryption.policy).Statement[1].Principal.Service == "logs.us-gov-west-1.amazonaws.com"
    error_message = "In GovCloud the logs principal must be logs.us-gov-west-1.amazonaws.com."
  }

  assert {
    condition     = startswith(jsondecode(aws_kms_key.log_encryption.policy).Statement[1].Condition.ArnLike["kms:EncryptionContext:aws:logs:arn"], "arn:aws-us-gov:logs:us-gov-west-1:123456789012:")
    error_message = "In GovCloud the log-group encryption context must use the aws-us-gov partition."
  }
}

run "kms_deletion_window_is_configurable" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.log_encryption.deletion_window_in_days == 7
    error_message = "The module KMS key must use kms_key_deletion_window_in_days."
  }
}

run "rejects_fractional_kms_deletion_window" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7.5
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}

run "kms_deletion_window_defaults_to_30" {
  command = plan

  assert {
    condition     = aws_kms_key.log_encryption.deletion_window_in_days == 30
    error_message = "The default KMS deletion window must stay 30 days."
  }
}

run "rejects_out_of_range_kms_deletion_window" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 31
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}
