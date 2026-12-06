# security-hub-org

Enables AWS Security Hub with the default standards and organization
auto-enrollment. Deploy from the Security Hub delegated administrator
account.

## Usage

```hcl
module "security_hub_org" {
  source = "../../modules/security-hub-org"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| CA-7, RA-5, SI-4 | KSI-MLA-EVC, KSI-CNA-EIS |

## Notes

The organization configuration only works in the delegated administrator
account, after the management account has created
`aws_securityhub_organization_admin_account`. Designating an account also
enables Security Hub in it, which makes this module's
`aws_securityhub_account` fail as already enabled, so enable first and
designate second: have the designation `depends_on` this module's
`security_hub_account_id` output and pass its `id` back in as
`delegated_admin_account_id`. `examples/management-account-baseline` does
exactly that. If the account was designated before this module ran,
import the hub instead:
`terraform import module.security_hub_org.aws_securityhub_account.this <account-id>`.

Security Hub has since introduced a "central configuration" model (managed
via `aws_securityhub_organization_configuration`'s `organization_configuration`
block with `configuration_type = "CENTRAL"`) as an alternative to the
per-account "local" model this module uses. Central configuration lets a
delegated administrator push policy to member accounts rather than each
account auto-enabling its own standards — worth considering for larger
organizations. `organization_configuration_type = "CENTRAL"` sets the type
and turns member auto-enable off (Security Hub requires it), but this
module does not create the configuration policies central configuration
then needs, and it needs a finding aggregation region. `"LOCAL"` sets the
local model explicitly; `null` (the default) leaves it unset.

To subscribe NIST SP 800-53 Rev5 only, set `enable_default_standards =
false` and `auto_enable_standards = false` (with `enable_nist_800_53`
left true) before the first apply: changing `enable_default_standards`
later makes the AWS provider replace the hub, which disables Security Hub
in the account first.

## Prerequisites

Most Security Hub CSPM controls are backed by AWS Config rules. Turn on
AWS Config recording in every account and region where standards are
enabled (see `modules/config-conformance-pack`), or those controls report
failures or no data. Config bills per configuration item, separately from
Security Hub. This applies in every partition.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06: 4 resources. The NIST standards
  ARN rendered as
  `arn:aws-us-gov:securityhub:us-gov-west-1::standards/nist-800-53/v/5.0.0`,
  and `describe-standards` in that region lists the same ARN.
- No input changes are needed. The ARN is built from `data.aws_partition`
  and the provider's region.
- Designate the delegated administrator first, as described in Notes. The
  plan passes without a designation, but the organization configuration
  fails when it is created.
- For a low-cost test org, set `enable_default_standards = false` and
  `auto_enable_standards = false` to keep NIST SP 800-53 only.
- Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| auto_enable_standards | Automatically enable default security standards for new accounts joining the organization. Ignored (NONE) when organization_configuration_type is CENTRAL. | `bool` | `true` | no |
| delegated_admin_account_id | Account ID of the Security Hub delegated administrator. Pass aws_securityhub_organization_admin_account.<name>.id when the same root designates it: the organization configuration then waits for the designation, and the plan fails if this module's provider is not that account. Security Hub itself is still enabled first, which the designation needs to not collide with (designating an account enables Security Hub in it). null skips both. | `string` | `null` | no |
| enable_default_standards | Enable Security Hub's default standards (AWS Foundational Security Best Practices and CIS AWS Foundations) in this account. Set false, with enable_nist_800_53 = true, to subscribe NIST SP 800-53 Rev5 only. Set it before the first apply: the AWS provider replaces the Security Hub account resource when it changes, which disables and re-enables Security Hub in this account. To drop default standards from an existing deployment, unsubscribe them in Security Hub instead. | `bool` | `true` | no |
| enable_finding_aggregator | Make this region the Security Hub aggregation region, collecting findings from all regions. Set true in exactly one region of the delegated admin account. | `bool` | `false` | no |
| enable_nist_800_53 | Subscribe this account to the NIST SP 800-53 Rev5 standard, the control catalog FedRAMP is built on. | `bool` | `true` | no |
| organization_configuration_type | Security Hub organization configuration type: LOCAL (each account is configured on its own; new members are auto-enabled) or CENTRAL (the delegated administrator configures accounts with configuration policies, which this module does not create; auto-enable is then off). CENTRAL needs a finding aggregation region, and this module's provider must target that home region (enable_finding_aggregator = true here). null (the default) leaves the type to Security Hub, as before. | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| security_hub_account_id | ID of the Security Hub account resource (indicates Security Hub is enabled) |
<!-- END_TF_DOCS -->
