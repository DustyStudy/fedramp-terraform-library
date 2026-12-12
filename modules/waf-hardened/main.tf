locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition
}

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

# KMS CMK for WAF Logging
data "aws_iam_policy_document" "waf_kms" {
  #checkov:skip=CKV_AWS_109:KMS root account scoping
  #checkov:skip=CKV_AWS_111:KMS key management write access
  #checkov:skip=CKV_AWS_356:KMS key policy wildcard scoping
  statement {
    sid    = "AllowRootAccountAdmin"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }

  # Required: CloudWatch Logs makes its own encrypt/decrypt calls as the
  # logs service, not as the IAM principal that created the log group.
  # Without this statement, log delivery to a KMS-encrypted log group
  # fails outright — this isn't optional hardening, it's how CloudWatch
  # Logs KMS encryption works at all.
  statement {
    sid    = "AllowCloudWatchLogsEncrypt"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "waf" {
  description             = "KMS Key for WAF CloudWatch Log Group"
  deletion_window_in_days = var.kms_key_deletion_window_in_days
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.waf_kms.json
}

# CloudWatch Log Group for WAF (Must start with aws-waf-logs-)
resource "aws_cloudwatch_log_group" "waf" {
  name              = "aws-waf-logs-${var.environment}"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.waf.arn
}

resource "aws_wafv2_web_acl" "this" {
  name        = "${var.environment}-fedramp-waf-acl"
  description = "FedRAMP SC-5 / SI-3 Compliant Web ACL with OWASP Core Rules and Rate Limiting"
  scope       = var.scope

  default_action {
    allow {}
  }

  # 1. AWS Managed Common Rule Set (OWASP Top 10)
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        dynamic "rule_action_override" {
          for_each = toset(lookup(var.rule_action_overrides, "AWSManagedRulesCommonRuleSet", []))
          content {
            name = rule_action_override.value
            action_to_use {
              count {}
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "CommonRuleSetMetric"
      sampled_requests_enabled   = false
    }
  }

  # 2. AWS Managed Known Bad Inputs Rule Set
  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"

        dynamic "rule_action_override" {
          for_each = toset(lookup(var.rule_action_overrides, "AWSManagedRulesKnownBadInputsRuleSet", []))
          content {
            name = rule_action_override.value
            action_to_use {
              count {}
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "KnownBadInputsMetric"
      sampled_requests_enabled   = false
    }
  }

  # 2b. AWS Managed SQL Injection Rule Set (SI-10), on by default.
  dynamic "rule" {
    for_each = var.enable_sqli_rule_set ? [1] : []
    content {
      name     = "AWSManagedRulesSQLiRuleSet"
      priority = 25

      override_action {
        none {}
      }

      statement {
        managed_rule_group_statement {
          name        = "AWSManagedRulesSQLiRuleSet"
          vendor_name = "AWS"

          dynamic "rule_action_override" {
            for_each = toset(lookup(var.rule_action_overrides, "AWSManagedRulesSQLiRuleSet", []))
            content {
              name = rule_action_override.value
              action_to_use {
                count {}
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "SQLiRuleSetMetric"
        sampled_requests_enabled   = false
      }
    }
  }

  # 3. AWS Managed IP Reputation List
  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"

        dynamic "rule_action_override" {
          for_each = toset(lookup(var.rule_action_overrides, "AWSManagedRulesAmazonIpReputationList", []))
          content {
            name = rule_action_override.value
            action_to_use {
              count {}
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "IpReputationMetric"
      sampled_requests_enabled   = false
    }
  }

  # 3b. AWS Managed Windows Rule Set (SC-7, SI-10), off by default. A stopgap
  # for IIS and ASP.NET exploits; patching the hosts is still the fix (SI-2).
  # AWS ships new CVE rules in this group as count, so they block only when
  # named in windows_rule_set_block_rules.
  dynamic "rule" {
    for_each = var.enable_windows_rule_set ? [1] : []
    content {
      name     = "AWSManagedRulesWindowsRuleSet"
      priority = 35

      override_action {
        none {}
      }

      statement {
        managed_rule_group_statement {
          name        = "AWSManagedRulesWindowsRuleSet"
          vendor_name = "AWS"
          version     = var.windows_rule_set_version

          dynamic "rule_action_override" {
            for_each = toset(lookup(var.rule_action_overrides, "AWSManagedRulesWindowsRuleSet", []))
            content {
              name = rule_action_override.value
              action_to_use {
                count {}
              }
            }
          }

          dynamic "rule_action_override" {
            for_each = toset(var.windows_rule_set_block_rules)
            content {
              name = rule_action_override.value
              action_to_use {
                block {}
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = true
        metric_name                = "WindowsRuleSetMetric"
        sampled_requests_enabled   = false
      }
    }
  }

  # 4. Rate-Based DoS Mitigation (SC-5)
  rule {
    name     = "RateLimitPerIp"
    priority = 40

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = var.rate_limit_threshold
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "RateLimitMetric"
      sampled_requests_enabled   = false
    }
  }

  # Sampling is off everywhere: sampled requests keep full headers, so the
  # Authorization and Cookie redaction in the logging config would not cover
  # them. Turn it on per rule only while tuning, then off again.
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.environment}-waf-overall-metrics"
    sampled_requests_enabled   = false
  }

  lifecycle {
    # Fails at plan, before the KMS key and log group are created.
    precondition {
      condition     = !(var.scope == "CLOUDFRONT" && local.partition == "aws-us-gov")
      error_message = "CLOUDFRONT scope is not available in AWS GovCloud (US); use REGIONAL with an ALB or API Gateway."
    }
  }
}

# Attach Logging Configuration (AU-2 / AU-12 / CKV2_AWS_31)
resource "aws_wafv2_web_acl_logging_configuration" "this" {
  log_destination_configs = [aws_cloudwatch_log_group.waf.arn]
  resource_arn            = aws_wafv2_web_acl.this.arn

  # Credentials and session tokens must not land in the log group in
  # cleartext (AU-9 / IA-5): redact them before delivery.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }

  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
}
