# Using the library

How the tracks and folders fit together, how to call and pin a module, and
what FIPS endpoints need from you. The full list of modules is in
[MODULES.md](MODULES.md).

## Three tracks

- **`moderate/`** and **`high/`** map to the NIST SP 800-53 Rev5 control
  baselines. High reuses Moderate's modules with tighter values rather
  than duplicating module code: longer log and backup retention, a
  dedicated EBS CMK, and a 16-character password minimum. Both tracks
  send AWS API calls to FIPS endpoints (see [FIPS endpoints](#fips-endpoints)).
- **`fedramp-20x/`** is *not* a control baseline. FedRAMP 20x
  certifications are validated against machine-readable **Key Security
  Indicators (KSIs)**: a fundamentally different assessment model.
  FedRAMP's "Consolidated Rules for 2026" moved 20x from pilot to a
  generally available certification path (effective 2026-06-24) and
  finalized 10 KSI clusters. See [`fedramp-20x/README.md`](../fedramp-20x/README.md) for the current
  cluster list and a cross-reference of which existing modules already
  satisfy each one.

## Repository layout

```
modules/              Shared baseline modules used across all three tracks
moderate/             Rev5 Moderate baseline, by control family
high/                 Rev5 High: reuses moderate/ with tfvars overrides
fedramp-20x/          KSI-to-module cross-reference, no Terraform (CNA, IAM, MLA, SVC, INR, CMT, RPL, PIY, SCR, CED)
docs/                 Control mapping, verification record, compliance guides
examples/             Management-account and member-account baselines composed from the modules
proof/                Live-test fixtures, not reference code (see proof/README.md)
tests/                pytest and SQL fixtures for the module Lambdas
scripts/check.sh      The fast checks CI and the Claude Code Stop hook run
```

## Call a module

1. Start with `modules/`: these are the foundational building blocks
   (organization CloudTrail, AWS Config, GuardDuty, Security Hub, IAM
   password policy) that nearly every control family in Moderate, High, and
   every KSI category in 20x depends on. Each module is self-contained
   with its own `variables.tf`, `main.tf`, `outputs.tf`, and `README.md`.
2. Reference the modules you need from your own root Terraform
   configuration:
   ```hcl
   module "org_cloudtrail" {
     source          = "github.com/DustyStudy/fedramp-terraform-library//modules/org-cloudtrail?ref=v5.1.0"
     organization_id = "o-xxxxxxxxxx"
   }
   ```
   Pin module sources to a reviewed release tag (or full commit SHA) and upgrade
   explicitly after reviewing the changelog and Terraform plan. The provider lock
   file does not pin Git module sources. `SECURITY.md` says which release
   line gets fixes and how to [verify a release](../SECURITY.md#verifying-a-release)
   (`gh release verify`, and for releases after v3.0.0 `sha256sum -c` and
   `gh attestation verify`).

3. Check [`control-mapping.md`](control-mapping.md) to see which NIST 800-53 control IDs (or
   KSI IDs) each module addresses, and use it to build your control
   implementation evidence for your SSP.

[`examples/`](../examples/README.md) composes a realistic set of the modules
into a management-account and a member-account baseline, and covers two
duplicate-resource conflicts that only showed up once modules were wired
together.

## FIPS endpoints

Every root configuration in this repo (`moderate/`, `high/`, `examples/`) sets
`use_fips_endpoint = var.use_fips_endpoint` on the AWS provider, defaulting to
`true`, so all Terraform API calls go to FIPS 140 validated endpoints. Under
FedRAMP's `CMU-CSO-UVM`, validated crypto is a MUST for Class D and a SHOULD for
Class C.

- **Calling the modules from your own root?** Modules don't configure
  providers, so set `use_fips_endpoint = true` in your own `provider "aws"`
  block (or export `AWS_USE_FIPS_ENDPOINT=true`).
- **Coverage checked:** every service these modules call resolves to a FIPS
  endpoint in us-east-1, us-west-2, us-gov-west-1 and us-gov-east-1. This was
  checked against the AWS SDK's endpoint rules and DNS, including S3 and S3
  Control. In GovCloud, the FIPS endpoints for many services are the standard
  regional hostnames ([AWS FIPS endpoints](https://aws.amazon.com/compliance/fips/)).
- **Identity Center needs dual-stack for FIPS in commercial regions.** AWS's
  [FIPS hostnames](https://docs.aws.amazon.com/general/latest/gr/sso.html) for
  it end in `.api.aws`. With FIPS alone the SDK builds
  `sso-fips.<region>.amazonaws.com`, which does not exist. So
  `identity-center-access-auditor` and `stale-account-detector` also turn
  dual-stack on for their Identity Center clients. AWS has these hostnames only
  in the US and Canadian commercial regions, so set `use_fips_endpoint = false`
  on both modules elsewhere. In v2.0.0 through v5.1.0 those clients use the
  standard, non-FIPS endpoints in commercial regions. In GovCloud the standard
  endpoint is the FIPS one.
- **S3 bucket names must not contain dots.** S3 FIPS endpoints are
  virtual-hosted only. `trail_name` and `config_bucket_name` validate this.
- FIPS endpoints protect the API channel. Data-plane TLS (load balancers,
  databases, your application) is configured separately; see
  [`modules/fips-vpc-endpoints`](../modules/fips-vpc-endpoints/README.md)
  and [`COVERAGE-GAPS.md`](COVERAGE-GAPS.md).
