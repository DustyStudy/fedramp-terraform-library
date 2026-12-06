# incident-notifications

Central incident-notification SNS topic that aggregates high-severity
findings from GuardDuty and Security Hub into a single feed.

## Usage

```hcl
module "incident_notifications" {
  source = "../../moderate/incident-response/incident-notifications"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| IR-4, IR-5, IR-6 | KSI-INR-RIR, KSI-INR-AAR |

## Notes

This gets findings into one place. It is not an incident response plan —
see `docs/COVERAGE-GAPS.md` at the repo root for what FedRAMP expects
beyond alert routing (a written plan, defined roles, tested tabletop
exercises).

The Security Hub rule routes only active (not archived) findings and, by
default, leaves GuardDuty findings to the GuardDuty rule so each one is
delivered once. That assumes GuardDuty events reach the same event bus:
if Security Hub here aggregates other regions or accounts and GuardDuty
does not, set `exclude_guardduty_from_securityhub = false`.

The rules only receive events when GuardDuty and/or Security Hub is enabled
in the same account and region, or when their findings reach this event
bus. Otherwise the topic stays silent.

## GovCloud

Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1` with
`use_fips_endpoint = true` on 2026-12-06: 7 resources. The one ARN the
module builds (the key-policy account root) is in the `arn:aws-us-gov:`
partition. No inputs differ. The event sources (`aws.guardduty`,
`aws.securityhub`) and the `events.amazonaws.com` principal are the same in
GovCloud. In the test account GuardDuty and Security Hub are off, so these
rules would receive no events there (checked read-only; not applied).

Live results: see docs/LIVE-PROOF.md.

<!-- BEGIN_TF_DOCS -->
## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| exclude_guardduty_from_securityhub | Leave GuardDuty findings out of the Security Hub rule, so a finding the GuardDuty rule already routed is not delivered a second time. Set false if Security Hub in this account and region aggregates findings from regions or accounts whose GuardDuty events do not reach this event bus; those would otherwise not be routed at all. | `bool` | `true` | no |
| guardduty_severity_threshold | Minimum GuardDuty finding severity to route here (7.0+ is High per GuardDuty's severity scale; 4.0-6.9 is Medium, 0.1-3.9 is Low). | `number` | `7` | no |
| kms_key_deletion_window_in_days | Waiting period (7-30 days) before the module's KMS key(s) are deleted after destroy. Applies to every key this module creates. | `number` | `30` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| incident_notification_topic_arn | Central SNS topic for high-severity security findings — subscribe your ticketing system, SOAR pipeline, or on-call paging integration. |
<!-- END_TF_DOCS -->
