# kms-cmk-baseline

Reusable customer-managed KMS key (CMK) with rotation enabled, for
encrypting data at rest in services that don't warrant a dedicated key.

## Usage

```hcl
module "app_data_key" {
  source              = "../../moderate/data-protection/kms-cmk-baseline"
  key_alias           = "app-data"
  # Commercial ARNs shown; in GovCloud pass arn:aws-us-gov: ARNs.
  admin_role_arn      = "arn:aws:iam::123456789012:role/SecurityAdmin"
  key_user_role_arns  = ["arn:aws:iam::123456789012:role/AppExecutionRole"]
}
```

## Control mapping

| Rev5 | 20x KSI |
|---|---|
| SC-12, SC-13, SC-28 | KSI-SVC-ASM |

## Notes

Deploy one instance of this module per workload or data-classification
tier rather than sharing a single key across unrelated systems — that
keeps blast radius contained if one workload's access needs to be revoked
or investigated independently of others.

Roles in `key_user_role_arns` can encrypt and decrypt with the key, and
can create grants on it only for AWS services (`kms:GrantIsForAWSResource`),
which is what launching an encrypted EBS volume or RDS instance needs. They
cannot create grants for other principals.

## GovCloud

- Planned with `terraform plan` against `aws-us-gov` in `us-gov-west-1`
  with FIPS endpoints on, on 2026-12-06 (hashicorp/aws 6.73.0): 2 to add.
  The key policy root principal was `arn:aws-us-gov:iam::<account>:root`.
- No input changes are needed. Pass role ARNs in the `aws-us-gov`
  partition for `admin_role_arn` and `key_user_role_arns`.
- Live results: see docs/LIVE-PROOF.md.
