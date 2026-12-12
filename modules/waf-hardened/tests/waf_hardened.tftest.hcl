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

override_resource {
  target          = aws_kms_key.waf
  override_during = plan
  values = {
    arn = "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/waf"
  }
}

run "managed_rule_groups_block" {
  command = plan

  assert {
    condition = toset(flatten([
      for r in aws_wafv2_web_acl.this.rule : [for m in r.statement[0].managed_rule_group_statement : m.name]
      ])) == toset([
      "AWSManagedRulesCommonRuleSet",
      "AWSManagedRulesKnownBadInputsRuleSet",
      "AWSManagedRulesSQLiRuleSet",
      "AWSManagedRulesAmazonIpReputationList",
    ])
    error_message = "The web ACL must use the common, known-bad-inputs, SQL injection and IP reputation rule groups (SC-7, SI-3, SI-10)."
  }

  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.this.rule :
      length(r.override_action[0].none) == 1 && length(r.statement[0].managed_rule_group_statement[0].rule_action_override) == 0 && r.statement[0].managed_rule_group_statement[0].vendor_name == "AWS"
      if length(r.statement[0].managed_rule_group_statement) > 0
    ])
    error_message = "Managed rule groups must keep their own block actions, not be overridden to count."
  }

  assert {
    condition     = length(distinct([for r in aws_wafv2_web_acl.this.rule : r.priority])) == length(aws_wafv2_web_acl.this.rule)
    error_message = "Rule priorities must be unique."
  }

  assert {
    condition     = !contains([for r in aws_wafv2_web_acl.this.rule : r.name], "AWSManagedRulesWindowsRuleSet")
    error_message = "The Windows rule group must stay off unless enable_windows_rule_set is true: it adds WCU and can block existing traffic."
  }
}

run "windows_rule_set_is_opt_in" {
  command = plan

  variables {
    enable_windows_rule_set = true
  }

  assert {
    condition = one([
      for r in aws_wafv2_web_acl.this.rule : r.statement[0].managed_rule_group_statement[0].name if r.name == "AWSManagedRulesWindowsRuleSet"
    ]) == "AWSManagedRulesWindowsRuleSet"
    error_message = "enable_windows_rule_set must add the AWSManagedRulesWindowsRuleSet rule group (SC-7, SI-10)."
  }

  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.this.rule :
      length(r.override_action[0].none) == 1 && length(r.statement[0].managed_rule_group_statement[0].rule_action_override) == 0 && r.statement[0].managed_rule_group_statement[0].vendor_name == "AWS" && contains(["", null], r.statement[0].managed_rule_group_statement[0].version)
      if length(r.statement[0].managed_rule_group_statement) > 0
    ])
    error_message = "With no overrides and no version set, every managed rule group must come from AWS, keep its own rule actions and use the default version."
  }

  assert {
    condition     = length(distinct([for r in aws_wafv2_web_acl.this.rule : r.priority])) == length(aws_wafv2_web_acl.this.rule) && length(aws_wafv2_web_acl.this.rule) == 6
    error_message = "The Windows rule group must be a sixth rule with its own priority."
  }

  assert {
    condition     = alltrue([for r in aws_wafv2_web_acl.this.rule : !r.visibility_config[0].sampled_requests_enabled && r.visibility_config[0].cloudwatch_metrics_enabled])
    error_message = "The Windows rule group must send metrics and keep request sampling off like the other rules (SC-28)."
  }
}

run "windows_rule_set_pins_version_and_overrides_rule_actions" {
  command = plan

  variables {
    enable_windows_rule_set      = true
    windows_rule_set_version     = "Version_2.8"
    windows_rule_set_block_rules = ["IIS2Bleed_URIPATH", "IISStaleQueryPointerAuthBypass"]
    rule_action_overrides = {
      AWSManagedRulesWindowsRuleSet = ["PowerShellCommands_BODY"]
    }
  }

  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.this.rule :
      r.name == "AWSManagedRulesWindowsRuleSet" ? r.statement[0].managed_rule_group_statement[0].version == "Version_2.8" : contains(["", null], r.statement[0].managed_rule_group_statement[0].version)
      if length(r.statement[0].managed_rule_group_statement) > 0
    ])
    error_message = "windows_rule_set_version must pin the Windows rule group only."
  }

  assert {
    condition = one([
      for r in aws_wafv2_web_acl.this.rule : toset([
        for o in r.statement[0].managed_rule_group_statement[0].rule_action_override : o.name if length(o.action_to_use[0].block) == 1
      ]) if r.name == "AWSManagedRulesWindowsRuleSet"
    ]) == toset(["IIS2Bleed_URIPATH", "IISStaleQueryPointerAuthBypass"])
    error_message = "Rules in windows_rule_set_block_rules must be overridden to block: AWS ships its new CVE rules as count."
  }

  assert {
    condition = one([
      for r in aws_wafv2_web_acl.this.rule : [
        for o in r.statement[0].managed_rule_group_statement[0].rule_action_override : o.name if length(o.action_to_use[0].count) == 1
      ] if r.name == "AWSManagedRulesWindowsRuleSet"
    ]) == ["PowerShellCommands_BODY"]
    error_message = "The named rule must be overridden to count in the Windows rule group."
  }

  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.this.rule :
      length(r.statement[0].managed_rule_group_statement[0].rule_action_override) == 0
      if length(r.statement[0].managed_rule_group_statement) > 0 && r.name != "AWSManagedRulesWindowsRuleSet"
    ])
    error_message = "Windows overrides must not touch the other rule groups."
  }
}

run "rejects_windows_rule_in_both_block_and_count" {
  command = plan

  variables {
    enable_windows_rule_set      = true
    windows_rule_set_block_rules = ["IIS2Bleed_URIPATH"]
    rule_action_overrides = {
      AWSManagedRulesWindowsRuleSet = ["IIS2Bleed_URIPATH"]
    }
  }

  expect_failures = [var.windows_rule_set_block_rules]
}

run "rejects_windows_rule_set_version_without_prefix" {
  command = plan

  variables {
    enable_windows_rule_set  = true
    windows_rule_set_version = "2.8"
  }

  expect_failures = [var.windows_rule_set_version]
}

run "rate_limit_blocks_per_ip" {
  command = plan

  variables {
    rate_limit_threshold = 500
  }

  assert {
    condition     = one([for r in aws_wafv2_web_acl.this.rule : r.statement[0].rate_based_statement[0].limit if r.name == "RateLimitPerIp"]) == 500 && one([for r in aws_wafv2_web_acl.this.rule : r.statement[0].rate_based_statement[0].aggregate_key_type if r.name == "RateLimitPerIp"]) == "IP"
    error_message = "The rate limit must follow rate_limit_threshold (SC-5)."
  }

  assert {
    condition     = length(one([for r in aws_wafv2_web_acl.this.rule : r.action[0].block if r.name == "RateLimitPerIp"])) == 1
    error_message = "Requests over the rate limit must be blocked."
  }
}

run "logging_redacts_credentials" {
  command = plan

  assert {
    condition     = !aws_wafv2_web_acl.this.visibility_config[0].sampled_requests_enabled && alltrue([for r in aws_wafv2_web_acl.this.rule : !r.visibility_config[0].sampled_requests_enabled])
    error_message = "Request sampling must be off: sampled requests keep the Authorization and Cookie headers that logging redacts (SC-28)."
  }

  assert {
    condition     = toset([for f in aws_wafv2_web_acl_logging_configuration.this.redacted_fields : f.single_header[0].name]) == toset(["authorization", "cookie"])
    error_message = "WAF logs must redact the Authorization and Cookie headers (AU-9, SC-28)."
  }

  assert {
    condition     = startswith(aws_cloudwatch_log_group.waf.name, "aws-waf-logs-") && aws_cloudwatch_log_group.waf.retention_in_days >= 365
    error_message = "WAF can only log to a group named aws-waf-logs-*, kept at least 365 days (AU-11)."
  }

  assert {
    condition     = aws_cloudwatch_log_group.waf.kms_key_id == "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/waf"
    error_message = "WAF logs must be encrypted with the module's CMK (SC-28)."
  }

  assert {
    condition     = aws_kms_key.waf.enable_key_rotation && aws_kms_key.waf.deletion_window_in_days >= 7 && aws_kms_key.waf.deletion_window_in_days <= 30
    error_message = "The WAF log CMK must rotate and keep a 7 to 30 day deletion window (SC-12)."
  }

  assert {
    condition     = strcontains(aws_kms_key.waf.policy, "arn:aws-us-gov:iam::123456789012:root") && strcontains(aws_kms_key.waf.policy, "logs.us-gov-west-1.amazonaws.com")
    error_message = "In aws-us-gov the key policy must use the arn:aws-us-gov root ARN and the region's logs service principal."
  }
}

run "rule_action_overrides_count_named_rules_only" {
  command = plan

  variables {
    rule_action_overrides = {
      AWSManagedRulesCommonRuleSet = ["SizeRestrictions_BODY"]
    }
  }

  assert {
    condition = one([
      for r in aws_wafv2_web_acl.this.rule : [
        for o in r.statement[0].managed_rule_group_statement[0].rule_action_override : o.name if length(o.action_to_use[0].count) == 1
      ] if r.name == "AWSManagedRulesCommonRuleSet"
    ]) == ["SizeRestrictions_BODY"]
    error_message = "The named rule must be overridden to count in its rule group."
  }

  assert {
    condition = alltrue([
      for r in aws_wafv2_web_acl.this.rule :
      length(r.statement[0].managed_rule_group_statement[0].rule_action_override) == 0
      if length(r.statement[0].managed_rule_group_statement) > 0 && r.name != "AWSManagedRulesCommonRuleSet"
    ])
    error_message = "Rule groups without an entry must keep every rule blocking."
  }
}

run "rejects_override_for_unknown_rule_group" {
  command = plan

  variables {
    rule_action_overrides = {
      AWSManagedRulesCommonRuleSets = ["SizeRestrictions_BODY"]
    }
  }

  expect_failures = [var.rule_action_overrides]
}

run "rejects_cloudfront_scope_in_govcloud" {
  command = plan

  variables {
    scope = "CLOUDFRONT"
  }

  expect_failures = [aws_wafv2_web_acl.this]
}

run "rejects_unknown_scope" {
  command = plan

  variables {
    scope = "GLOBAL"
  }

  expect_failures = [var.scope]
}

run "kms_deletion_window_is_configurable" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 7
  }

  assert {
    condition     = aws_kms_key.waf.deletion_window_in_days == 7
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

run "rejects_out_of_range_kms_deletion_window" {
  command = plan

  variables {
    kms_key_deletion_window_in_days = 31
  }

  expect_failures = [var.kms_key_deletion_window_in_days]
}
