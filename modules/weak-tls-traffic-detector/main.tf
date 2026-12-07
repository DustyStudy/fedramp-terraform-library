# Controls: NIST SP 800-53 Rev5 SC-8, SC-13, SI-4, CA-7 (relies on AU-2,
# AU-12 for the CloudTrail events and ELB logs it reads). FedRAMP 20x:
# KSI-SVC-SIN, KSI-MLA-RVL.
#
# A scheduled Lambda grades the TLS actually negotiated in live traffic
# (CloudTrail tlsDetails, and optionally ALB connection / NLB access logs)
# against NSA CSA PP-26-4956 and imports weak or legacy connections into
# Security Hub. Detective only.

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  partition = data.aws_partition.current.partition
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region

  function_name = "${var.name_prefix}-detect"
  logs_arn      = "arn:${local.partition}:logs:${local.region}:${local.account}:log-group"

  own_log_group_arn        = "${local.logs_arn}:/aws/lambda/${local.function_name}"
  cloudtrail_log_group_arn = "${local.logs_arn}:${var.cloudtrail_log_group_name}"

  # Each prefix in front of AWSLogs/, normalised to "" or "<prefix>/".
  elb_log_roots = [for p in var.elb_log_prefixes : trim(p, "/") == "" ? "" : "${trim(p, "/")}/"]
  elb_log_paths = [
    for root in local.elb_log_roots : "${root}AWSLogs/${local.account}/elasticloadbalancing/${local.region}/"
  ]
  elb_bucket_arn = "arn:${local.partition}:s3:::${var.elb_log_bucket}"

  # Read-only access to this account's and region's ELB log folders, only
  # when a bucket is given. A filtered for, since the two statements have
  # different shapes and a conditional would need matching types.
  elb_statements = [for statement in [
    {
      Effect    = "Allow"
      Action    = ["s3:ListBucket"]
      Resource  = local.elb_bucket_arn
      Condition = { StringLike = { "s3:prefix" = [for p in local.elb_log_paths : "${p}*"] } }
    },
    {
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = [for p in local.elb_log_paths : "${local.elb_bucket_arn}/${p}*"]
    },
  ] : statement if var.elb_log_bucket != ""]
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_file = "${path.module}/lambda/detect_weak_tls.py"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_sns_topic" "findings" {
  name = "${var.name_prefix}-findings"
  # The module's own CMK (AWS-0136).
  kms_master_key_id = aws_kms_key.log_encryption.arn
}

# Failure alarms only: findings go to Security Hub. Only CloudWatch
# alarms in this account may publish (confused-deputy guard).
resource "aws_sns_topic_policy" "findings" {
  arn = aws_sns_topic.findings.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AllowCloudWatchAlarms"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.findings.arn
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account }
      }
    }]
  })
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.notification_email != "" ? 1 : 0
  topic_arn = aws_sns_topic.findings.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

resource "aws_kms_key" "log_encryption" {
  description             = "Encrypts the ${var.name_prefix} Lambda's log group, DLQ, alarm topic and environment variables."
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_key_deletion_window_in_days

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnableIAMUserPermissions"
        Effect    = "Allow"
        Principal = { AWS = "arn:${local.partition}:iam::${local.account}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogsUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "logs.${local.region}.amazonaws.com" }
        Action = [
          "kms:Encrypt*",
          "kms:Decrypt*",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*",
        ]
        Resource = "*"
        Condition = {
          ArnLike = {
            "kms:EncryptionContext:aws:logs:arn" = local.own_log_group_arn
          }
        }
      },
      {
        Sid       = "AllowSQSUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "sqs.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = { "kms:CallerAccount" = local.account }
        }
      },
      {
        # The failure alarms publish to the encrypted topic.
        Sid       = "AllowCloudWatchAlarmsUseOfKey"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account }
        }
      },
    ]
  })
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-dlq"
  kms_master_key_id         = aws_kms_key.log_encryption.arn
  message_retention_seconds = 1209600
}

resource "aws_iam_role" "lambda_exec" {
  name = "${var.name_prefix}-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
      # Confused-deputy guard: Lambda can assume this role only for a
      # function in this account.
      Condition = {
        StringEquals = { "aws:SourceAccount" = local.account }
      }
    }]
  })
}

resource "aws_iam_role_policy" "lambda_exec" {
  name = "${var.name_prefix}-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        # Its own log group only, which Terraform creates below.
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${local.own_log_group_arn}:*"
      },
      {
        # Queries only the CloudTrail log group. Both ARN forms, since IAM
        # matches a log group with or without the trailing ":*".
        Effect   = "Allow"
        Action   = ["logs:StartQuery", "logs:GetQueryResults"]
        Resource = [local.cloudtrail_log_group_arn, "${local.cloudtrail_log_group_arn}:*"]
      },
      {
        # Stops its own query when the run nears its timeout. StopQuery has
        # no resource type in the Service Authorization Reference, so IAM
        # only matches "*".
        Effect   = "Allow"
        Action   = ["logs:StopQuery"]
        Resource = "*"
      },
      {
        # Imports into this account's own default product only.
        Effect   = "Allow"
        Action   = ["securityhub:BatchImportFindings"]
        Resource = "arn:${local.partition}:securityhub:${local.region}:${local.account}:product/${local.account}/default"
      },
      {
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.dlq.arn
      },
      {
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource = aws_kms_key.log_encryption.arn
      },
      {
        Effect   = "Allow"
        Action   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
        Resource = "*"
      },
    ], local.elb_statements)
  })
}

resource "aws_cloudwatch_log_group" "detect" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.log_encryption.arn
}

resource "aws_lambda_function" "detect" {
  # checkov:skip=CKV_AWS_117: Control-plane only Lambda (CloudWatch Logs,
  # S3 and Security Hub APIs over public AWS endpoints) - no customer VPC
  # resources touched.
  function_name                  = local.function_name
  description                    = "Grades negotiated TLS in CloudTrail and ELB logs against NSA PP-26-4956 and imports weak or legacy connections into Security Hub."
  role                           = aws_iam_role.lambda_exec.arn
  handler                        = "detect_weak_tls.lambda_handler"
  runtime                        = "python3.12"
  timeout                        = 900
  memory_size                    = 512
  reserved_concurrent_executions = var.reserved_concurrent_executions
  filename                       = data.archive_file.lambda_zip.output_path
  source_code_hash               = data.archive_file.lambda_zip.output_base64sha256
  kms_key_arn                    = aws_kms_key.log_encryption.arn
  code_signing_config_arn        = var.code_signing_config_arn

  tracing_config {
    mode = "Active"
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  environment {
    variables = {
      CLOUDTRAIL_LOG_GROUP_NAME = var.cloudtrail_log_group_name
      QUERY_WINDOW_HOURS        = tostring(var.query_window_hours)
      ELB_LOG_BUCKET            = var.elb_log_bucket
      ELB_LOG_PREFIXES          = jsonencode(var.elb_log_prefixes)
      MAX_ELB_LOG_OBJECTS       = tostring(var.max_elb_log_objects)
      AWS_USE_FIPS_ENDPOINT     = tostring(var.use_fips_endpoint)
    }
  }

  # The role may not create its log group, so it has to exist first.
  depends_on = [aws_cloudwatch_log_group.detect]
}

# A failed run goes straight to the DLQ and the alarms. The default two
# async retries would repeat the reads, and the next run's window overlaps.
resource "aws_lambda_function_event_invoke_config" "detect" {
  function_name          = aws_lambda_function.detect.function_name
  maximum_retry_attempts = 0
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.name_prefix}-schedule"
  description         = "Triggers the weak TLS traffic detector on a schedule."
  schedule_expression = var.schedule_expression
  # Off until the account has been tuned: see the README.
  state = var.enabled ? "ENABLED" : "DISABLED"
}

resource "aws_cloudwatch_event_target" "detect" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.detect.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detect.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

resource "aws_cloudwatch_metric_alarm" "errors" {
  alarm_name          = "${var.name_prefix}-errors"
  alarm_description   = "The ${var.name_prefix} Lambda failed or timed out, so that window was not checked."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.detect.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.findings.arn]
}

resource "aws_cloudwatch_metric_alarm" "dlq" {
  alarm_name          = "${var.name_prefix}-dlq"
  alarm_description   = "The ${var.name_prefix} dead-letter queue holds a failed run. Stays in alarm until the queue is emptied."
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.findings.arn]
}
