# CloudWatch Logs metric filters and alarms for the 14 detections in the CIS
# AWS Foundations Benchmark (mirrored as AWS Security Hub CSPM controls
# CloudWatch.1 through CloudWatch.14). Those 14 filter patterns are copied
# verbatim from AWS's own documentation -- Security Hub CSPM's checks fail if
# the exact prescribed pattern isn't used, so these are not paraphrased or
# simplified.
#
# Beyond the CIS 14: two MFA-change alarms (IAM and IAM Identity Center) and
# an optional unexpected-secret-read alarm (only with expected_secret_readers).
#
# Deploy against the CloudWatch Logs log group created by
# modules/org-cloudtrail (or any log group receiving CloudTrail management
# events).
#
# Control mapping:
#   Rev5 (Moderate/High): AU-6, AU-6(1), AU-12, SI-4, CA-7, IR-4
#   FedRAMP 20x: KSI-MLA-LET (comprehensive logging), KSI-MLA-RVL (persistent
#     log review and audit)

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}


# SNS topics encrypted with the AWS-managed key (alias/aws/sns) silently
# drop messages from cloudwatch.amazonaws.com: that key's policy can't be edited to
# allow the service to use it. A customer-managed key whose policy trusts
# the publishing service is required for the notification path to work.
data "aws_iam_policy_document" "cis_alarms_kms" {
  #checkov:skip=CKV_AWS_109:KMS administrative operations require root account wildcard
  #checkov:skip=CKV_AWS_111:KMS key management requires write access for key admins
  #checkov:skip=CKV_AWS_356:KMS key policies require wildcard resource within the key definition itself
  statement {
    sid    = "AllowRootAccountAdmin"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudWatchAlarmsPublish"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_kms_key" "cis_alarms" {
  description             = "KMS key for the CIS benchmark alarm SNS topic"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.cis_alarms_kms.json
}

resource "aws_sns_topic" "cis_alarms" {
  name              = "cis-benchmark-alarms"
  kms_master_key_id = aws_kms_key.cis_alarms.arn
  tags              = { "fedramp:security" = "true" }
}

data "aws_iam_policy_document" "cis_alarms_topic" {
  statement {
    effect  = "Allow"
    actions = ["sns:Publish"]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    resources = [aws_sns_topic.cis_alarms.arn]

    # Only alarms in this account may publish (confused-deputy guard).
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_sns_topic_policy" "cis_alarms" {
  arn    = aws_sns_topic.cis_alarms.arn
  policy = data.aws_iam_policy_document.cis_alarms_topic.json
}

# --- RootAccountUsage ---
resource "aws_cloudwatch_log_metric_filter" "root_usage" {
  name           = "RootAccountUsage"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"

  metric_transformation {
    name          = "RootAccountUsage"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "root_usage" {
  alarm_name          = "cis-root-account-usage"
  alarm_description   = "Root user activity detected."
  namespace           = "LogMetrics"
  metric_name         = "RootAccountUsage"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- UnauthorizedApiCalls ---
resource "aws_cloudwatch_log_metric_filter" "unauthorized_api_calls" {
  name           = "UnauthorizedApiCalls"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.errorCode=\"*UnauthorizedOperation\") || ($.errorCode=\"AccessDenied*\")}"

  metric_transformation {
    name          = "UnauthorizedApiCalls"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "unauthorized_api_calls" {
  alarm_name          = "cis-unauthorized-api-calls"
  alarm_description   = "Unauthorized API call(s) detected."
  namespace           = "LogMetrics"
  metric_name         = "UnauthorizedApiCalls"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- ConsoleSignInWithoutMfa ---
resource "aws_cloudwatch_log_metric_filter" "console_signin_without_mfa" {
  name           = "ConsoleSignInWithoutMfa"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"

  metric_transformation {
    name          = "ConsoleSignInWithoutMfa"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "console_signin_without_mfa" {
  alarm_name          = "cis-console-signin-without-mfa"
  alarm_description   = "IAM user console sign-in without MFA detected."
  namespace           = "LogMetrics"
  metric_name         = "ConsoleSignInWithoutMfa"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- IamPolicyChanges ---
resource "aws_cloudwatch_log_metric_filter" "iam_policy_changes" {
  name           = "IamPolicyChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=iam.amazonaws.com) && (($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy))}"

  metric_transformation {
    name          = "IamPolicyChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "iam_policy_changes" {
  alarm_name          = "cis-iam-policy-changes"
  alarm_description   = "IAM policy change detected."
  namespace           = "LogMetrics"
  metric_name         = "IamPolicyChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- CloudTrailConfigChanges ---
resource "aws_cloudwatch_log_metric_filter" "cloudtrail_config_changes" {
  name           = "CloudTrailConfigChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=CreateTrail) || ($.eventName=UpdateTrail) || ($.eventName=DeleteTrail) || ($.eventName=StartLogging) || ($.eventName=StopLogging)}"

  metric_transformation {
    name          = "CloudTrailConfigChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "cloudtrail_config_changes" {
  alarm_name          = "cis-cloudtrail-config-changes"
  alarm_description   = "CloudTrail configuration change detected."
  namespace           = "LogMetrics"
  metric_name         = "CloudTrailConfigChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- ConsoleAuthFailures ---
resource "aws_cloudwatch_log_metric_filter" "console_auth_failures" {
  name           = "ConsoleAuthFailures"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=ConsoleLogin) && ($.errorMessage=\"Failed authentication\")}"

  metric_transformation {
    name          = "ConsoleAuthFailures"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "console_auth_failures" {
  alarm_name          = "cis-console-auth-failures"
  alarm_description   = "Failed console authentication attempt(s) detected."
  namespace           = "LogMetrics"
  metric_name         = "ConsoleAuthFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- CmkDisableOrScheduledDeletion ---
resource "aws_cloudwatch_log_metric_filter" "cmk_disable_or_delete" {
  name           = "CmkDisableOrScheduledDeletion"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=kms.amazonaws.com) && (($.eventName=DisableKey) || ($.eventName=ScheduleKeyDeletion))}"

  metric_transformation {
    name          = "CmkDisableOrScheduledDeletion"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "cmk_disable_or_delete" {
  alarm_name          = "cis-cmk-disable-or-delete"
  alarm_description   = "Customer managed KMS key disabled or scheduled for deletion."
  namespace           = "LogMetrics"
  metric_name         = "CmkDisableOrScheduledDeletion"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- S3BucketPolicyChanges ---
resource "aws_cloudwatch_log_metric_filter" "s3_bucket_policy_changes" {
  name           = "S3BucketPolicyChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=s3.amazonaws.com) && (($.eventName=PutBucketAcl) || ($.eventName=PutBucketPolicy) || ($.eventName=PutBucketCors) || ($.eventName=PutBucketLifecycle) || ($.eventName=PutBucketReplication) || ($.eventName=DeleteBucketPolicy) || ($.eventName=DeleteBucketCors) || ($.eventName=DeleteBucketLifecycle) || ($.eventName=DeleteBucketReplication))}"

  metric_transformation {
    name          = "S3BucketPolicyChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "s3_bucket_policy_changes" {
  alarm_name          = "cis-s3-bucket-policy-changes"
  alarm_description   = "S3 bucket policy or configuration change detected."
  namespace           = "LogMetrics"
  metric_name         = "S3BucketPolicyChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- ConfigConfigurationChanges ---
resource "aws_cloudwatch_log_metric_filter" "config_config_changes" {
  name           = "ConfigConfigurationChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=config.amazonaws.com) && (($.eventName=StopConfigurationRecorder) || ($.eventName=DeleteDeliveryChannel) || ($.eventName=PutDeliveryChannel) || ($.eventName=PutConfigurationRecorder))}"

  metric_transformation {
    name          = "ConfigConfigurationChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "config_config_changes" {
  alarm_name          = "cis-config-configuration-changes"
  alarm_description   = "AWS Config configuration change detected."
  namespace           = "LogMetrics"
  metric_name         = "ConfigConfigurationChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- SecurityGroupChanges ---
resource "aws_cloudwatch_log_metric_filter" "security_group_changes" {
  name           = "SecurityGroupChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=AuthorizeSecurityGroupIngress) || ($.eventName=AuthorizeSecurityGroupEgress) || ($.eventName=RevokeSecurityGroupIngress) || ($.eventName=RevokeSecurityGroupEgress) || ($.eventName=CreateSecurityGroup) || ($.eventName=DeleteSecurityGroup)}"

  metric_transformation {
    name          = "SecurityGroupChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "security_group_changes" {
  alarm_name          = "cis-security-group-changes"
  alarm_description   = "Security group change detected."
  namespace           = "LogMetrics"
  metric_name         = "SecurityGroupChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- NaclChanges ---
resource "aws_cloudwatch_log_metric_filter" "nacl_changes" {
  name           = "NaclChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=CreateNetworkAcl) || ($.eventName=CreateNetworkAclEntry) || ($.eventName=DeleteNetworkAcl) || ($.eventName=DeleteNetworkAclEntry) || ($.eventName=ReplaceNetworkAclEntry) || ($.eventName=ReplaceNetworkAclAssociation)}"

  metric_transformation {
    name          = "NaclChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "nacl_changes" {
  alarm_name          = "cis-nacl-changes"
  alarm_description   = "Network ACL change detected."
  namespace           = "LogMetrics"
  metric_name         = "NaclChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- NetworkGatewayChanges ---
resource "aws_cloudwatch_log_metric_filter" "network_gateway_changes" {
  name           = "NetworkGatewayChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=CreateCustomerGateway) || ($.eventName=DeleteCustomerGateway) || ($.eventName=AttachInternetGateway) || ($.eventName=CreateInternetGateway) || ($.eventName=DeleteInternetGateway) || ($.eventName=DetachInternetGateway)}"

  metric_transformation {
    name          = "NetworkGatewayChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "network_gateway_changes" {
  alarm_name          = "cis-network-gateway-changes"
  alarm_description   = "Network gateway change detected."
  namespace           = "LogMetrics"
  metric_name         = "NetworkGatewayChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- RouteTableChanges ---
resource "aws_cloudwatch_log_metric_filter" "route_table_changes" {
  name           = "RouteTableChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=ec2.amazonaws.com) && (($.eventName=CreateRoute) || ($.eventName=CreateRouteTable) || ($.eventName=ReplaceRoute) || ($.eventName=ReplaceRouteTableAssociation) || ($.eventName=DeleteRouteTable) || ($.eventName=DeleteRoute) || ($.eventName=DisassociateRouteTable))}"

  metric_transformation {
    name          = "RouteTableChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "route_table_changes" {
  alarm_name          = "cis-route-table-changes"
  alarm_description   = "Route table change detected."
  namespace           = "LogMetrics"
  metric_name         = "RouteTableChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- VpcChanges ---
resource "aws_cloudwatch_log_metric_filter" "vpc_changes" {
  name           = "VpcChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventName=CreateVpc) || ($.eventName=DeleteVpc) || ($.eventName=ModifyVpcAttribute) || ($.eventName=AcceptVpcPeeringConnection) || ($.eventName=CreateVpcPeeringConnection) || ($.eventName=DeleteVpcPeeringConnection) || ($.eventName=RejectVpcPeeringConnection) || ($.eventName=AttachClassicLinkVpc) || ($.eventName=DetachClassicLinkVpc) || ($.eventName=DisableVpcClassicLink) || ($.eventName=EnableVpcClassicLink)}"

  metric_transformation {
    name          = "VpcChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "vpc_changes" {
  alarm_name          = "cis-vpc-changes"
  alarm_description   = "VPC configuration change detected."
  namespace           = "LogMetrics"
  metric_name         = "VpcChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- MfaDeviceChanges ---
# Not a CIS control: an attacker with a stolen session registers their own
# MFA device to keep access.
resource "aws_cloudwatch_log_metric_filter" "mfa_device_changes" {
  name           = "MfaDeviceChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{($.eventSource=iam.amazonaws.com) && (($.eventName=CreateVirtualMFADevice) || ($.eventName=EnableMFADevice) || ($.eventName=DeactivateMFADevice) || ($.eventName=DeleteVirtualMFADevice) || ($.eventName=ResyncMFADevice))}"

  metric_transformation {
    name          = "MfaDeviceChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "mfa_device_changes" {
  alarm_name          = "cis-mfa-device-changes"
  alarm_description   = "IAM MFA device registered, removed or resynced."
  namespace           = "LogMetrics"
  metric_name         = "MfaDeviceChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- UnexpectedSecretReads ---
# Only created when expected_secret_readers is set: alerting on every read
# of every secret is too noisy to be useful. GetParameterHistory is included
# because it returns SecureString values when called with decryption.
locals {
  secret_reads_pattern = "{(($.eventSource=secretsmanager.amazonaws.com && $.eventName=GetSecretValue) || ($.eventSource=ssm.amazonaws.com && ($.eventName=GetParameter || $.eventName=GetParameters || $.eventName=GetParametersByPath || $.eventName=GetParameterHistory)))${join("", [for p in var.expected_secret_readers : " && $.userIdentity.arn!=\"${p}\""])}}"
}

resource "aws_cloudwatch_log_metric_filter" "secret_reads" {
  count          = length(var.expected_secret_readers) > 0 ? 1 : 0
  name           = "UnexpectedSecretReads"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = local.secret_reads_pattern

  lifecycle {
    precondition {
      condition     = length(local.secret_reads_pattern) <= 1024
      error_message = "The secret-read filter pattern is ${length(local.secret_reads_pattern)} characters; CloudWatch Logs allows at most 1024. Shorten expected_secret_readers: use fewer entries or cover several principals with one * wildcard."
    }
  }

  metric_transformation {
    name          = "UnexpectedSecretReads"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "secret_reads" {
  count               = length(var.expected_secret_readers) > 0 ? 1 : 0
  alarm_name          = "cis-unexpected-secret-reads"
  alarm_description   = "Secret or parameter read by a principal not in expected_secret_readers."
  namespace           = "LogMetrics"
  metric_name         = "UnexpectedSecretReads"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}

# --- IdentityCenterMfaChanges ---
# MFA devices and passkeys of Identity Center directory users are managed
# through the Identity Store event group (sso-directory and identitystore
# sources). AWS documents the sources but not the event names, so this matches
# any change whose name contains Mfa or WebAuthn. readOnly is a JSON boolean:
# "IS FALSE" matches it, "=false" never does.
resource "aws_cloudwatch_log_metric_filter" "identity_center_mfa_changes" {
  name           = "IdentityCenterMfaChanges"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = "{(($.eventSource=sso-directory.amazonaws.com) || ($.eventSource=identitystore.amazonaws.com)) && ($.readOnly IS FALSE) && (($.eventName=\"*Mfa*\") || ($.eventName=\"*WebAuthn*\"))}"

  metric_transformation {
    name          = "IdentityCenterMfaChanges"
    namespace     = "LogMetrics"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "identity_center_mfa_changes" {
  alarm_name          = "cis-identity-center-mfa-changes"
  alarm_description   = "IAM Identity Center MFA device or passkey registered, changed or removed."
  namespace           = "LogMetrics"
  metric_name         = "IdentityCenterMfaChanges"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.cis_alarms.arn]
}
