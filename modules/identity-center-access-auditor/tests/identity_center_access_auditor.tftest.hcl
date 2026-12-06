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

run "role_is_read_only" {
  command = plan

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : [
        for a in s.Action : !startswith(a, "sso:") || startswith(a, "sso:List") || startswith(a, "sso:Describe") || startswith(a, "sso:Get")
      ]
    ]))
    error_message = "The auditor is detective only: its Identity Center permissions must be List/Describe/Get."
  }
}

run "settings_reach_the_lambda" {
  command = plan

  variables {
    sensitive_wildcard_services  = ["iam", "kms"]
    flag_direct_user_assignments = false
    escalation_actions           = ["iam:PutRolePolicy", "iam:PassRole"]
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.ESCALATION_ACTIONS == "iam:PutRolePolicy,iam:PassRole"
    error_message = "escalation_actions must reach the Lambda."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.SENSITIVE_WILDCARD_SERVICES == "iam,kms"
    error_message = "sensitive_wildcard_services must reach the Lambda."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.FLAG_DIRECT_USER_ASSIGNMENTS == "false"
    error_message = "flag_direct_user_assignments must reach the Lambda."
  }

  assert {
    condition     = aws_lambda_function.audit.environment[0].variables.AWS_USE_FIPS_ENDPOINT == "true"
    error_message = "The Lambda's SDK calls must use FIPS endpoints by default."
  }
}

run "escalation_actions_default_to_the_lambda_list" {
  command = plan

  assert {
    condition     = !contains(keys(aws_lambda_function.audit.environment[0].variables), "ESCALATION_ACTIONS")
    error_message = "With escalation_actions unset, the Lambda must use its built-in list."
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
    condition     = length(aws_lambda_function.audit.dead_letter_config) == 1
    error_message = "Failed scheduled invocations must land in a dead-letter queue."
  }
}

run "topic_uses_the_module_cmk" {
  command = plan

  assert {
    condition     = aws_sns_topic.audit.kms_master_key_id == aws_kms_key.log_encryption.arn
    error_message = "The SNS topic must be encrypted with the module's customer-managed key, not aws/sns."
  }
}

run "exec_role_trust_limited_to_this_account" {
  command = plan

  assert {
    condition     = jsondecode(aws_iam_role.lambda_exec.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    error_message = "The Lambda execution role trust must carry an aws:SourceAccount condition for this account."
  }
}

run "rejects_zero_reserved_concurrency" {
  command = plan

  variables {
    reserved_concurrent_executions = 0
  }

  expect_failures = [var.reserved_concurrent_executions]
}

run "failed_runs_alarm_and_are_not_retried" {
  command = plan

  assert {
    condition     = aws_lambda_function_event_invoke_config.audit.maximum_retry_attempts == 0
    error_message = "A failed scan must not be re-run twice by the default async retries."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.errors.metric_name == "Errors" && aws_cloudwatch_metric_alarm.errors.alarm_actions == toset([aws_sns_topic.audit.arn])
    error_message = "Lambda errors must alarm to the module's SNS topic."
  }

  assert {
    condition     = aws_cloudwatch_metric_alarm.dlq.metric_name == "ApproximateNumberOfMessagesVisible" && aws_cloudwatch_metric_alarm.dlq.alarm_actions == toset([aws_sns_topic.audit.arn])
    error_message = "A message in the DLQ must alarm to the module's SNS topic."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_kms_key.log_encryption.policy).Statement : s
      if try(s.Principal.Service, "") == "cloudwatch.amazonaws.com" && s.Condition.StringEquals["aws:SourceAccount"] == "123456789012"
    ]) == 1
    error_message = "CloudWatch alarms in this account must be able to use the topic's key, or the alarm notification is dropped."
  }

  assert {
    condition     = jsondecode(aws_sns_topic_policy.audit.policy).Statement[0].Principal.Service == "cloudwatch.amazonaws.com"
    error_message = "The topic policy must let CloudWatch alarms publish."
  }
}

run "times_out_at_the_lambda_maximum" {
  command = plan

  assert {
    condition     = aws_lambda_function.audit.timeout == 900
    error_message = "A large organization needs the maximum timeout to walk every assignment."
  }
}

run "aws_managed_policies_are_readable_and_nothing_else_in_iam" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(aws_iam_role_policy.lambda_exec.policy).Statement : s.Resource
      if length([for a in flatten([s.Action]) : a if startswith(a, "iam:")]) > 0
    ] == ["arn:aws:iam::aws:policy/*"]
    error_message = "IAM read access must be limited to AWS-managed policies."
  }
}

run "govcloud_partition_and_region" {
  command = plan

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

run "kms_deletion_window_can_be_shortened" {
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
