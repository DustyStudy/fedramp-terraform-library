# waf-hardened

A regional (or CloudFront-scoped) WAFv2 Web ACL with four AWS-managed
rule groups (Common Rule Set, Known Bad Inputs, SQL injection, Amazon IP
Reputation List; three when `enable_sqli_rule_set = false`), a rate-based rule for DoS mitigation, and KMS-encrypted logging to
CloudWatch Logs. An opt-in fifth rule group, `AWSManagedRulesWindowsRuleSet`,
is for web ACLs in front of Windows hosts (see
[Windows rule group](#windows-rule-group-iis-and-aspnet)).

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

## Windows rule group (IIS and ASP.NET)

Off by default, so upgrading changes nothing. Set
`enable_windows_rule_set = true` on web ACLs in front of Windows workloads
to add `AWSManagedRulesWindowsRuleSet` at priority 35. AWS lists the group
at 200 WCU, which brings the module to about 1,327 WCU, under the 1,500
included WCU.

```hcl
module "waf_hardened" {
  source                   = "../../modules/waf-hardened"
  enable_windows_rule_set  = true
  windows_rule_set_version = "Version_2.8"

  # After checking what these count against your traffic:
  windows_rule_set_block_rules = [
    "ASPNetDynamicCompilationRCE_URIPATH",
    "IISStaleQueryPointerAuthBypass",
    "IIS2Bleed_URIPATH",
    "IIS2Bleed_Range_HEADER",
  ]
}
```

Why it was added: AWS Security Bulletin
[2026-212-AWS](https://aws.amazon.com/security/security-bulletins/2026-212-aws/)
(2026-12-11) covers three Microsoft issues on IIS and ASP.NET hosts:
CVE-2026-142748 (.NET Framework remote code execution), CVE-2026-145705
(HTTP.sys information disclosure) and CVE-2026-105519 (IIS remote code
execution). It says to apply Microsoft's December 2026 updates, to put
internet-facing IIS and ASP.NET hosts behind AWS WAF or restrict inbound
access until they are patched, and that version 2.8 of this rule group
has rules for all three. See also the
[CISA alert](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching).

- **The CVE rules count; they do not block until you say so.** The
  [AWS Managed Rules changelog](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-changelog.html)
  entry for version 2.8 (2026-12-11) says its new rules use the Count
  action: `ASPNetDynamicCompilationRCE_URIPATH` (CVE-2026-142748, added in
  2.7), `IISStaleQueryPointerAuthBypass` (CVE-2026-105519),
  `IIS2Bleed_URIPATH` and `IIS2Bleed_Range_HEADER` (CVE-2026-145705). Name
  them in `windows_rule_set_block_rules` to block. The group's older
  `WindowsShellCommands_*` and `PowerShellCommands_*` rules block as soon
  as the group is on.
- **Patching is the fix (SI-2).** The bulletin calls patching "the only
  complete fix", and warns that a WAF rule keyed on the request URL alone
  does not cover every route for CVE-2026-142748. The rule group supports
  SC-7 and SI-10 as a stopgap in front of unpatched hosts; it does not
  meet SI-2. `ssm-patching-hardened` in this library patches Amazon Linux
  2023 only, so Windows hosts need their own patch baseline.
- **Version.** With `windows_rule_set_version = null` AWS WAF uses the
  group's default version, which this module does not check. Run
  `aws wafv2 list-available-managed-rule-group-versions --vendor-name AWS --name AWSManagedRulesWindowsRuleSet --scope REGIONAL`
  and pin a version (2.8 or later for these CVEs) if the default is
  older. Copy the version name from that output; `Version_2.8` above
  follows AWS's naming and was not checked against the API. AWS expires
  old versions, so a pin has to be moved forward over time.

Rollout:

1. Run `aws wafv2 describe-managed-rule-group --vendor-name AWS --name AWSManagedRulesWindowsRuleSet --scope REGIONAL`
   in the target region. It confirms the group exists there and returns
   its capacity and rule names.
2. Set `enable_windows_rule_set = true` and the version. To start with
   nothing blocking, list the group's block rules from step 1 under
   `AWSManagedRulesWindowsRuleSet` in `rule_action_overrides`; the CVE
   rules already count.
3. Watch the counts in the WAF log group and the `WindowsRuleSetMetric`
   CloudWatch metrics.
4. Remove the count overrides and add the CVE rules to
   `windows_rule_set_block_rules`.

Rollback: set `enable_windows_rule_set = false`. The rule is removed from
the web ACL; nothing else changes.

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
- `AWSManagedRulesWindowsRuleSet` (opt-in) ran in `us-gov-west-1` on
  2026-12-24, pinned to `Version_2.9`, and blocked a PowerShell injection.
  It has not been checked in `us-gov-east-1`: run
  `describe-managed-rule-group` and
  `list-available-managed-rule-group-versions` there first.
- No other inputs change. ARNs and the logs service principal come from
  the partition and region data sources.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| enable_sqli_rule_set | Add the AWS managed SQL injection rule group (AWSManagedRulesSQLiRuleSet, 200 WCU), which blocks requests that look like SQL injection (SI-10). Test it against your traffic before production; set false if your app has no SQL backend or you filter SQLi elsewhere. | `bool` | `true` | no |
| enable_windows_rule_set | Add the AWS managed Windows rule group (AWSManagedRulesWindowsRuleSet, 200 WCU), which blocks Windows shell and PowerShell command injection and carries AWS's rules for IIS and ASP.NET CVEs (SC-7, SI-10). The CVE rules only count until you name them in windows_rule_set_block_rules. Off by default because it adds WCU and can block existing traffic; turn it on for web ACLs in front of Windows workloads. It is a stopgap until the hosts are patched, not a replacement for patching (SI-2). Ran in AWS GovCloud (US) in us-gov-west-1; not checked in us-gov-east-1 (see the module README). | `bool` | `false` | no |
| environment | n/a | `string` | `"fedramp"` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |
| log_retention_days | Retention period for WAF logs in days | `number` | `365` | no |
| rate_limit_threshold | Maximum requests allowed from a single IP per 5-minute window | `number` | `2000` | no |
| rule_action_overrides | Rules inside a managed rule group to switch from block to count, keyed by rule group name, e.g. { AWSManagedRulesCommonRuleSet = ["SizeRestrictions_BODY"] } for apps that take request bodies over 8 KB (uploads, large JSON). A counted rule still shows in metrics and logs but no longer blocks, so record each override as a deviation and cover the gap another way (SI-10). | `map(list(string))` | `{}` | no |
| scope | REGIONAL for ALB/API Gateway or CLOUDFRONT for edge distribution. CLOUDFRONT is commercial-partition only (us-east-1); AWS GovCloud (US) supports REGIONAL only. | `string` | `"REGIONAL"` | no |
| windows_rule_set_block_rules | Rules inside AWSManagedRulesWindowsRuleSet to switch from count to block. AWS ships new CVE rules in this group with the count action, so they block nothing until named here, e.g. ["ASPNetDynamicCompilationRCE_URIPATH", "IISStaleQueryPointerAuthBypass", "IIS2Bleed_URIPATH", "IIS2Bleed_Range_HEADER"] from version 2.8. Check what they count against your traffic first. Ignored unless enable_windows_rule_set is true. | `list(string)` | `[]` | no |
| windows_rule_set_version | Version of AWSManagedRulesWindowsRuleSet to pin, as named by `aws wafv2 list-available-managed-rule-group-versions`, e.g. "Version_2.8" (not "2.8"). null uses the version AWS currently sets as the default, which can be older than the newest static version. AWS expires old versions, so move the pin forward when it publishes a newer one. Ignored unless enable_windows_rule_set is true. | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| web_acl_arn | n/a |
| web_acl_id | n/a |
<!-- END_TF_DOCS -->
