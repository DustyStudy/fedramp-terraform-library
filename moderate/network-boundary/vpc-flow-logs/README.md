# vpc-flow-logs

Enables VPC Flow Logs (all traffic) delivered to an encrypted,
access-logged S3 bucket, for an existing VPC.

## Usage

```hcl
module "vpc_flow_logs" {
  source = "../../moderate/network-boundary/vpc-flow-logs"
  vpc_id = "vpc-xxxxxxxxxxxxxxxxx"
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SC-7, AU-2, AU-12 | KSI-CNA-ULN, KSI-MLA-LET |

## Notes

If you created your VPC through `modules/network-perimeter-vpc`, that
module already includes Flow Logs (to CloudWatch Logs) — you don't need
this module too. Use this one for a VPC that already exists outside that
module, or specifically if you want an S3 destination instead of
CloudWatch Logs.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06 (hashicorp/aws 6.73.0): 18 to add.
  Every ARN was in the `aws-us-gov` partition.
- No input changes are needed. Set `vpc_id` as in any region.
- The flow log bucket name is `vpc-flow-logs-<account>-<region>-<vpc_id>`.
  With `us-gov-west-1` and a 17-character VPC ID it is 62 characters, one
  under the S3 limit. The plan fails with a clear message if a region and
  VPC ID make it longer.
- Live results: see docs/LIVE-PROOF.md.
