# Plan-only tests. Dummy credentials plus overridden identity data keep the
# real AWS provider from calling AWS.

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
    partition = "aws-us-gov"
  }
}

run "unused_access_analyzer_uses_the_unused_access_type" {
  command = plan

  assert {
    condition     = aws_accessanalyzer_analyzer.unused_access[0].type == "ACCOUNT_UNUSED_ACCESS"
    error_message = "An unused-access analyzer must be created with the *_UNUSED_ACCESS type."
  }
}

# IAM refused the policy in the live proof: "Resource vendor must be fully
# qualified and cannot contain regexes."
run "boundary_resources_name_their_service" {
  command = plan

  assert {
    condition = alltrue([
      for resource in flatten([
        for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s.Resource
      ]) : resource == "*" || !strcontains(split(":", resource)[2], "*")
    ])
    error_message = "No ARN in the boundary may have a wildcard in its service field."
  }
}

run "boundary_scopes_s3_to_this_account" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      try(s.Condition.StringEquals["s3:ResourceAccount"], "") == "123456789012"
    ])
    error_message = "S3 access under the boundary must be limited to buckets this account owns."
  }
}

# AWS reference policy "Allows MFA-authenticated IAM users to manage their own
# credentials", statement DenyAllExceptListedIfNoMFA.
run "mfa_deny_exempts_what_the_aws_reference_exempts" {
  command = plan

  assert {
    condition = toset(jsondecode(data.aws_iam_policy_document.require_mfa.json).Statement[0].NotAction) == toset([
      "iam:CreateVirtualMFADevice",
      "iam:EnableMFADevice",
      "iam:GetUser",
      "iam:GetMFADevice",
      "iam:ListMFADevices",
      "iam:ListVirtualMFADevices",
      "iam:ResyncMFADevice",
      "sts:GetSessionToken",
    ])
    error_message = "By default the MFA deny must exempt exactly the actions AWS's reference policy exempts (no password change without MFA)."
  }
}

run "mfa_deny_can_exempt_first_sign_in_password_change" {
  command = plan

  variables {
    allow_password_change_without_mfa = true
  }

  assert {
    condition = length(setsubtract(
      ["iam:ChangePassword", "iam:GetAccountPasswordPolicy"],
      jsondecode(data.aws_iam_policy_document.require_mfa.json).Statement[0].NotAction
    )) == 0
    error_message = "allow_password_change_without_mfa must exempt both password actions from the MFA deny."
  }
}

run "boundary_passes_only_developer_path_roles_to_lambda" {
  command = plan

  variables {
    developer_role_path = "/team-a/"
  }

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      [s.Resource, s.Condition.StringEquals["iam:PassedToService"]]
      if s.Effect == "Allow" && contains(flatten([s.Action]), "iam:PassRole")
    ] == [["arn:aws-us-gov:iam::123456789012:role/team-a/*", "lambda.amazonaws.com"]]
    error_message = "iam:PassRole must be allowed once, on the developer role path only, and only to Lambda."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      alltrue([for a in flatten([s.Action]) : !startswith(a, "iam:") || a == "iam:PassRole"])
      if s.Effect == "Allow"
    ])
    error_message = "PassRole is the only iam: action the boundary may allow."
  }
}

run "boundary_rejects_a_role_path_that_covers_every_role" {
  command = plan

  variables {
    developer_role_path = "/"
  }

  expect_failures = [var.developer_role_path]
}

run "boundary_allows_kms_use_only_through_its_services" {
  command = plan

  assert {
    condition = [
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      toset(s.Condition.StringLike["kms:ViaService"])
      if s.Effect == "Allow" && contains(flatten([s.Action]), "kms:Decrypt")
      ] == [toset([
        "dynamodb.*.amazonaws.com", "lambda.*.amazonaws.com", "s3.*.amazonaws.com",
        "sns.*.amazonaws.com", "sqs.*.amazonaws.com",
    ])]
    error_message = "kms:Decrypt must be allowed only via the services the boundary allows."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      alltrue([for a in flatten([s.Action]) : !startswith(a, "logs:") || !strcontains(a, "*")])
      if s.Effect == "Allow"
    ])
    error_message = "CloudWatch Logs actions under the boundary must be listed, not wildcarded."
  }
}

run "boundary_denies_resource_policy_and_public_access_changes" {
  command = plan

  assert {
    condition = length(setsubtract(
      [
        "dynamodb:PutResourcePolicy",
        "lambda:AddPermission",
        "s3:PutBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketAcl",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutAccountPublicAccessBlock",
        "sns:AddPermission",
        "sns:SetTopicAttributes",
        "sqs:AddPermission",
        "sqs:SetQueueAttributes",
      ],
      flatten([
        for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
        s.Action if s.Effect == "Deny" && s.Resource == "*" && !can(s.Condition)
      ])
    )) == 0
    error_message = "The boundary must unconditionally deny the actions that expose a resource to other accounts or the public."
  }
}

run "boundary_denies_removing_itself" {
  command = plan

  assert {
    condition = length(setsubtract(
      ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"],
      flatten([
        for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
        s.Action if s.Effect == "Deny" && s.Resource == "*" && !can(s.Condition)
      ])
    )) == 0
    error_message = "Removing a permissions boundary must be denied without a condition."
  }
}

run "boundary_scopes_logs_query_results_to_lambda_log_groups" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      s.Resource if s.Effect == "Allow" && contains(flatten([s.Action]), "logs:GetQueryResults")
    ])) == toset(["arn:aws-us-gov:logs:*:123456789012:log-group:/aws/lambda/*"])
    error_message = "logs:GetQueryResults takes a log-group resource and must be allowed only on /aws/lambda/* log groups, never on \"*\"."
  }

  assert {
    condition = toset(flatten([
      for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement :
      [for a in flatten([s.Action]) : a if startswith(a, "logs:")]
      if s.Effect == "Allow" && contains(flatten([s.Resource]), "*")
    ])) == toset(["logs:DescribeLogGroups", "logs:StopQuery"])
    error_message = "Only logs:DescribeLogGroups and logs:StopQuery (no resource type) may be allowed on \"*\"."
  }
}

run "kms_key_deletion_window_is_configurable" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.root_usage_alerts.deletion_window_in_days == 7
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

run "unused_access_analyzer_created_by_default" {
  command = plan

  assert {
    condition     = length(aws_accessanalyzer_analyzer.unused_access) == 1
    error_message = "The unused-access analyzer must be created by default."
  }
}

run "unused_access_analyzer_can_be_turned_off" {
  command = plan

  variables {
    enable_unused_access_analyzer = false
  }

  assert {
    condition     = length(aws_accessanalyzer_analyzer.unused_access) == 0
    error_message = "enable_unused_access_analyzer = false must create no unused-access analyzer."
  }

  assert {
    condition     = output.unused_access_analyzer_arn == null
    error_message = "unused_access_analyzer_arn must be null when the analyzer is off."
  }
}

run "boundary_locks_tagged_security_topics" {
  command = plan

  assert {
    condition = alltrue([
      for action in ["sns:DeleteTopic", "sns:Subscribe", "sns:SetTopicAttributes", "sns:PutDataProtectionPolicy", "sns:TagResource", "sns:UntagResource"] :
      contains(one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySecurityTopicChanges"]).Action, action)
    ])
    error_message = "The boundary must deny deleting, subscribing to, reconfiguring or retagging security alert topics."
  }

  assert {
    condition = (
      toset(one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySubscriptionChanges"]).Action) == toset(["sns:SetSubscriptionAttributes", "sns:Unsubscribe"]) &&
      one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySubscriptionChanges"]).Resource == "*" &&
      try(one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySubscriptionChanges"]).Condition, null) == null
    )
    error_message = "Unsubscribe and SetSubscriptionAttributes carry no topic tag, so they must be denied unconditionally."
  }

  assert {
    condition     = one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySecurityTopicChanges"]).Condition.StringEquals["aws:ResourceTag/fedramp:security"] == "true"
    error_message = "The topic deny must key on the fedramp:security tag."
  }

  assert {
    condition     = aws_sns_topic.root_usage_alerts.tags["fedramp:security"] == "true"
    error_message = "The root usage alert topic must carry the fedramp:security tag."
  }

  assert {
    condition     = length([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySecurityLogBucketChanges"]) == 0
    error_message = "With no protected buckets the S3 deny is omitted (IAM rejects a statement with no resources)."
  }
}

run "boundary_locks_protected_log_buckets" {
  command = plan

  variables {
    protected_bucket_arns = ["arn:aws-us-gov:s3:::org-trail-logs"]
  }

  assert {
    condition = toset(one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySecurityLogBucketChanges"]).Resource) == toset([
      "arn:aws-us-gov:s3:::org-trail-logs",
      "arn:aws-us-gov:s3:::org-trail-logs/*",
    ])
    error_message = "The S3 deny must cover each protected bucket and its objects."
  }

  assert {
    condition = alltrue([
      for action in ["s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObject", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning", "s3:PutBucketLogging", "s3:PutBucketObjectLockConfiguration", "s3:PutReplicationConfiguration", "s3:PutEncryptionConfiguration", "s3:BypassGovernanceRetention"] :
      contains(one([for s in jsondecode(data.aws_iam_policy_document.developer_permission_boundary.json).Statement : s if s.Sid == "DenySecurityLogBucketChanges"]).Action, action)
    ])
    error_message = "The S3 deny must cover writes, deletes, lifecycle and versioning on protected buckets."
  }
}

run "protected_bucket_arns_rejects_object_paths" {
  command = plan

  variables {
    protected_bucket_arns = ["arn:aws:s3:::logs/*"]
  }

  expect_failures = [var.protected_bucket_arns]
}
