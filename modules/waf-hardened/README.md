# waf-hardened

A regional (or CloudFront-scoped) WAFv2 Web ACL with four AWS-managed
rule groups (Common Rule Set, Known Bad Inputs, SQL injection, Amazon IP
Reputation List; three when `enable_sqli_rule_set = false`), a rate-based rule for DoS mitigation, and KMS-encrypted logging to
CloudWatch Logs.

## Usage

```hcl
module "waf_hardened" {
  source                = "../../modules/waf-hardened"
  environment           = "prod"
  scope                 = "REGIONAL"
  rate_limit_threshold  = 2000
  log_retention_days    = 365
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SC-5, SI-3, AU-2 | KSI-CNA-RVP, KSI-CNA-MAT |

## Notes

- This module creates the Web ACL and its logging configuration only —
  associate it with an ALB, API Gateway, or CloudFront distribution
  separately via `aws_wafv2_web_acl_association` (or the CloudFront
  distribution's `web_acl_id` argument), using `web_acl_arn` from this
  module's outputs.
- If you set `scope = "CLOUDFRONT"`, the Web ACL, its KMS key, and its
  CloudWatch Logs group must all be created in `us-east-1` regardless of
  where the rest of your stack lives — that's a WAFv2/CloudFront
  requirement, not something this module enforces for you. This applies
  to the commercial partition only; see GovCloud below.
- The CloudWatch Logs group name (`aws-waf-logs-${var.environment}`) is
  intentionally prefixed `aws-waf-logs-` — WAFv2 logging configuration
  requires that exact prefix on the destination log group, or log
  delivery fails silently.
- `rate_limit_threshold` (default 2000) is requests per 5-minute window
  per source IP — tune it against your actual traffic patterns before
  relying on the default in production; too low blocks legitimate bursty
  traffic, too high defeats the point of the rule.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints (`use_fips_endpoint = true`) on 2026-12-06.
- Use `scope = "REGIONAL"` (the default) with an ALB or API Gateway.
  GovCloud has no CloudFront and no `us-east-1`, and WAFv2 there rejects
  the `CLOUDFRONT` scope. The module fails at plan if you set
  `scope = "CLOUDFRONT"` in `aws-us-gov`.
- All four managed rule groups exist in `us-gov-west-1` (checked with
  `describe-managed-rule-group`, not by plan). With the rate rule they use
  about 1,127 WCU, under the 1,500 included WCU.
- No other inputs change. ARNs and the logs service principal come from
  the partition and region data sources.
- Not applied in GovCloud. Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| enable_sqli_rule_set | Add the AWS managed SQL injection rule group (AWSManagedRulesSQLiRuleSet, 200 WCU), which blocks requests that look like SQL injection (SI-10). Test it against your traffic before production; set false if your app has no SQL backend or you filter SQLi elsewhere. | `bool` | `true` | no |
| environment | n/a | `string` | `"fedramp"` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| log_retention_days | Retention period for WAF logs in days | `number` | `365` | no |
| rate_limit_threshold | Maximum requests allowed from a single IP per 5-minute window | `number` | `2000` | no |
| rule_action_overrides | Rules inside a managed rule group to switch from block to count, keyed by rule group name, e.g. { AWSManagedRulesCommonRuleSet = ["SizeRestrictions_BODY"] } for apps that take request bodies over 8 KB (uploads, large JSON). A counted rule still shows in metrics and logs but no longer blocks, so record each override as a deviation and cover the gap another way (SI-10). | `map(list(string))` | `{}` | no |
| scope | REGIONAL for ALB/API Gateway or CLOUDFRONT for edge distribution. CLOUDFRONT is commercial-partition only (us-east-1); AWS GovCloud (US) supports REGIONAL only. | `string` | `"REGIONAL"` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| web_acl_arn | n/a |
| web_acl_id | n/a |
<!-- END_TF_DOCS -->
