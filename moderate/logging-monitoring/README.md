# logging-monitoring (root)

Deploys [`modules/logging-monitoring`](../../modules/logging-monitoring/README.md) with FIPS endpoints on.
See the module README for inputs, outputs and what it covers.

## GovCloud

Deploy it in the account and region that hold the CloudTrail log group:
for an organization trail, the management account in the trail's home
region. The trail must already deliver to CloudWatch Logs. Set
`cloudtrail_log_group_name` to that log group. See the module README's
GovCloud section for what was planned. Live results: see
docs/LIVE-PROOF.md.
