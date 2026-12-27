"""The Identity Center clients must call hostnames that exist, and FIPS ones when FIPS is on."""

import pytest

LAMBDAS = [
    "modules/identity-center-access-auditor/lambda/audit_identity_center_access.py",
    "modules/stale-account-detector/lambda/detect_stale_accounts.py",
]


@pytest.mark.parametrize("path", LAMBDAS)
@pytest.mark.parametrize(
    ("region", "fips", "host"),
    [
        # The amazonaws.com -fips names do not exist; AWS publishes these under api.aws.
        ("us-east-1", "true", "{}-fips.us-east-1.api.aws"),
        ("us-west-2", "true", "{}-fips.us-west-2.api.aws"),
        ("us-east-1", "false", "{}.us-east-1.amazonaws.com"),
        # GovCloud's standard endpoint is the FIPS one.
        ("us-gov-west-1", "true", "{}.us-gov-west-1.amazonaws.com"),
        ("us-gov-east-1", "true", "{}.us-gov-east-1.amazonaws.com"),
    ],
)
def test_identity_center_hostnames(load_lambda, path, region, fips, host):
    fn = load_lambda(
        path,
        AWS_DEFAULT_REGION=region,
        AWS_USE_FIPS_ENDPOINT=fips,
        SNS_TOPIC_ARN="arn:aws:sns:us-east-1:123456789012:report",
    )
    assert fn.sso_admin.meta.endpoint_url == "https://" + host.format("sso")
    assert fn.identitystore.meta.endpoint_url == "https://" + host.format("identitystore")
