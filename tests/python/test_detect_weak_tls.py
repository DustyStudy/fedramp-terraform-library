import gzip
import io
import itertools
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

LAMBDA = "modules/weak-tls-traffic-detector/lambda/detect_weak_tls.py"
NOW = 1_800_000_000  # 2027-01-15T08:00:00Z
ACCOUNT = "123456789012"
CONTEXT = SimpleNamespace(
    invoked_function_arn=f"arn:aws-us-gov:lambda:us-gov-west-1:{ACCOUNT}:function:weak-tls-detect",
    get_remaining_time_in_millis=lambda: 900_000,
)
DAY = "AWSLogs/123456789012/elasticloadbalancing/us-gov-west-1/2027/01/15/"

# Fixture log lines, one per grade. ALB connection log fields 1-15 and NLB
# v3.0 access log fields, laid out as in the ELB docs' examples.
ALB_PQ = (
    "2027-01-15T07:00:00.000000Z 203.0.113.10 40000 443 TLSv1.3 TLS_AES_256_GCM_SHA384 0.004 - - - Success "
    "TID_pq X25519MLKEM768 app/web/50dc6c495c0c9188 10.0.0.5"
)
ALB_P256 = (
    "2027-01-15T07:01:00.000000Z 203.0.113.11 40001 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 0.004 "
    '"CN=client,O=Example Corp,C=US" NotBefore=2026-01-01T00:00:00Z;NotAfter=2027-06-01T00:00:00Z FEF2 Success '
    "TID_p256 secp256r1 app/web/50dc6c495c0c9188 10.0.0.5"
)
ALB_P384 = (
    "2027-01-15T07:02:00.000000Z 203.0.113.12 40002 443 TLSv1.2 ECDHE-ECDSA-AES256-GCM-SHA384 0.004 - - - Success "
    "TID_p384 secp384r1 app/web/50dc6c495c0c9188 10.0.0.5"
)
ALB_PLAIN = "2027-01-15T07:03:00.000000Z 203.0.113.13 40003 80 - - - - - - - TID_http - app/web/50dc6c495c0c9188 10.0.0.5"
NLB_TLS10 = (
    "tls 3.0 2027-01-15T07:04:00 net/api/c6e77e28c25b2234 g3d4b5e8bb8464cd 198.51.100.7:51341 10.0.1.9:443 5 2 98 246 - "
    "arn:aws-us-gov:acm:us-gov-west-1:123456789012:certificate/abc - ECDHE-RSA-AES128-SHA tlsv10 secp256r1 "
    'api.example.com - - - 2027-01-15T07:03:58 Success "-" - -'
)
NLB_TLS13_NO_KEX = (
    "tls 3.0 2027-01-15T07:05:00 net/api/c6e77e28c25b2234 g3d4b5e8bb8464cd 198.51.100.8:51342 10.0.1.9:443 5 2 98 246 - "
    "arn:aws-us-gov:acm:us-gov-west-1:123456789012:certificate/abc - TLS_AES_256_GCM_SHA384 tlsv13 - "
    'api.example.com - - - 2027-01-15T07:04:58 Success "-" - -'
)


@pytest.mark.parametrize(
    ("version", "cipher", "kex", "expected"),
    [
        ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768", "PASS"),
        ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "SecP384r1MLKEM1024", "PASS"),
        ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "secp384r1", "WARN"),
        ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "-", "WARN"),  # group not logged
        ("TLSv1.2", "ECDHE-ECDSA-AES256-GCM-SHA384", "secp521r1", "WARN"),
        ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "secp384r1", "WARN"),
        ("TLSv1.3", "TLS_AES_128_GCM_SHA256", "x25519", "FAIL"),  # agreed: the group decides
        ("TLSv1.3", "TLS_AES_128_GCM_SHA256", "secp256r1", "FAIL"),
        ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", "prime256v1", "FAIL"),
        ("TLSv1.1", "ECDHE-RSA-AES256-GCM-SHA384", "secp384r1", "FAIL"),
        ("tlsv10", "ECDHE-RSA-AES128-SHA", "-", "FAIL"),
        ("TLSv1", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "secp256r1", "FAIL"),
        ("TLSv1.2", "AES256-GCM-SHA384", "-", "FAIL"),  # RSA key exchange
        ("TLSv1.2", "TLS_RSA_WITH_AES_256_GCM_SHA384", "-", "FAIL"),
        ("TLSv1.2", "DHE-RSA-AES256-GCM-SHA384", "ffdhe3072", "WARN"),  # agreed: DH 3072+ is CNSA 1.0
        ("TLSv1.2", "DHE-RSA-AES256-GCM-SHA384", "-", "FAIL"),  # DH size not recorded
        ("TLSv1.2", "DHE-RSA-AES256-GCM-SHA384", "ffdhe2048", "FAIL"),
        ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "ffdhe4096", "WARN"),
        ("TLSv1.2", "ECDHE-ECDSA-AES256-SHA384", "secp384r1", "FAIL"),  # CBC
        ("-", "-", "-", None),
    ],
)
def test_grade(load_lambda, version, cipher, kex, expected):
    fn = load_lambda(LAMBDA)
    verdict = fn.grade(version, cipher, kex)
    assert (verdict[0] if verdict else None) == expected


def test_ml_kem_768_pass_says_it_is_not_cnsa_2(load_lambda):
    fn = load_lambda(LAMBDA)
    assert "not CNSA 2.0" in fn.grade("TLSv1.3", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768")[1][0]
    assert "not CNSA 2.0" in fn.grade("TLSv1.3", "TLS_AES_256_GCM_SHA384", "SecP384r1MLKEM1024")[1][0]  # hybrid
    assert "not CNSA 2.0" not in fn.grade("TLSv1.3", "TLS_AES_256_GCM_SHA384", "MLKEM1024")[1][0]


def test_parse_lines(load_lambda):
    fn = load_lambda(LAMBDA)
    assert fn.parse_elb_line(ALB_P256) == (
        "app/web/50dc6c495c0c9188",
        "203.0.113.11",
        "2027-01-15T07:01:00.000000Z",
        "TLSv1.2",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "secp256r1",
    )
    assert fn.parse_elb_line(NLB_TLS10) == (
        "net/api/c6e77e28c25b2234",
        "198.51.100.7",
        "2027-01-15T07:04:00",
        "tlsv10",
        "ECDHE-RSA-AES128-SHA",
        "secp256r1",
    )
    # Older ALB connection logs end before tls_keyexchange.
    old = "2023-10-04T17:05:15.514108Z 203.0.113.1 36280 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 4.036 - - - Success TID_x"
    assert fn.parse_elb_line(old)[5] == "-"
    assert fn.parse_elb_line("garbage") is None


@pytest.mark.parametrize(
    "subject",
    [
        '"CN=a\\"',  # trailing backslash
        '"CN=a\\" X25519MLKEM768 app/fake/1 "b"',  # quote injection
        '"CN=a" - - Success TID_z X25519MLKEM768 app/fake/1 "x"',
    ],
)
def test_crafted_client_subject_cannot_pick_the_key_exchange(load_lambda, subject):
    fn = load_lambda(LAMBDA)
    line = ALB_P256.replace('"CN=client,O=Example Corp,C=US"', subject)
    parsed = fn.parse_elb_line(line)
    assert parsed is None or (parsed[5] == "secp256r1" and parsed[0] == "app/web/50dc6c495c0c9188")


def _rows(rows):
    return [[{"field": k, "value": str(v)} for k, v in row.items()] for row in rows]


@pytest.fixture
def make_fn(load_lambda):
    def _make(cloudtrail=(), objects=None, **env):
        module = load_lambda(LAMBDA, CLOUDTRAIL_LOG_GROUP_NAME="aws-cloudtrail-logs", **env)
        module.logs = MagicMock()
        module.logs.start_query.return_value = {"queryId": "q"}
        module.logs.get_query_results.return_value = {"status": "Complete", "results": _rows(cloudtrail)}
        module.securityhub = MagicMock()
        module.securityhub.batch_import_findings.return_value = {"FailedCount": 0, "SuccessCount": 1}
        module.s3 = MagicMock()
        objects = objects or {}
        modified = datetime(2027, 1, 15, 7, 30, tzinfo=UTC)
        module.s3.get_paginator.return_value.paginate.side_effect = lambda Bucket, Prefix: [
            {"Contents": [{"Key": k, "LastModified": modified} for k in objects if k.startswith(Prefix)]}
        ]
        module.s3.get_object.side_effect = lambda Bucket, Key: {"Body": io.BytesIO(gzip.compress(objects[Key].encode()))}
        module.time = MagicMock()
        module.time.time.return_value = NOW
        return module

    return _make


def _findings(fn):
    return [f for call in fn.securityhub.batch_import_findings.call_args_list for f in call.kwargs["Findings"]]


def test_cloudtrail_rows_become_graded_findings(make_fn):
    fn = make_fn(
        cloudtrail=[
            {
                "principal": "arn:aws-us-gov:sts::123456789012:assumed-role/app/i-0abc",
                "tlsDetails.tlsVersion": "TLSv1.3",
                "cipher": "TLS_AES_128_GCM_SHA256",
                "kex": "x25519",
                "calls": 42,
                "first_seen": "1799990000000",
                "last_seen": "1799999000000",
                "agent": "aws-cli/2.15.0",
                "service": "kms.amazonaws.com",
            },
            {
                "principal": "arn:aws-us-gov:iam::123456789012:user/ci",
                "tlsDetails.tlsVersion": "TLSv1.3",
                "cipher": "TLS_AES_256_GCM_SHA384",
                "kex": "-",
                "calls": 3,
                "first_seen": "2027-01-15 07:00:00.000",
                "last_seen": "2027-01-15 07:10:00.000",
            },
        ]
    )

    body = json.loads(fn.lambda_handler({}, CONTEXT)["body"])

    assert body == {"finding_count": 2, "grades": {"FAIL": 1, "WARN": 1, "PASS": 0}}
    fail, warn = _findings(fn)
    assert fail["Severity"]["Label"] == "HIGH" and fail["Compliance"]["Status"] == "FAILED"
    assert fail["ProductArn"] == "arn:aws-us-gov:securityhub:us-gov-west-1:123456789012:product/123456789012/default"
    assert fail["Resources"][0]["Id"].endswith("assumed-role/app/i-0abc")
    assert fail["Resources"][0]["Partition"] == "aws-us-gov"
    assert "aws-cli/2.15.0" in fail["Description"] and "x25519" in fail["Description"]
    assert fail["FirstObservedAt"].startswith("2027-01-15T")
    assert warn["Severity"]["Label"] == "LOW" and "unverified" in warn["Description"]
    # The query never asks for post-quantum rows, and its window is QUERY_WINDOW_HOURS.
    kwargs = fn.logs.start_query.call_args.kwargs
    assert "not like /MLKEM/" in kwargs["queryString"]
    assert "coalesce(userIdentity.sessionContext.sessionIssuer.arn, userIdentity.arn" in kwargs["queryString"]
    assert kwargs["endTime"] - kwargs["startTime"] == 25 * 3600


def test_finding_ids_are_stable_across_runs(make_fn):
    row = {"principal": "p", "tlsDetails.tlsVersion": "TLSv1.2", "cipher": "AES128-SHA", "kex": "-", "calls": 1}
    first, second = make_fn(cloudtrail=[row]), make_fn(cloudtrail=[row])
    first.lambda_handler({}, CONTEXT)
    second.lambda_handler({}, CONTEXT)
    assert _findings(first)[0]["Id"] == _findings(second)[0]["Id"]


def test_elb_logs_are_graded_and_pq_is_not_reported(make_fn):
    objects = {
        f"lb/{DAY}conn_log_123456789012_elasticloadbalancing_us-gov-west-1_app.web.50dc_20270115T0705Z_10.0.0.5_ab.log.gz": "\n".join(
            [ALB_PQ, ALB_P256, ALB_P256.replace("203.0.113.11", "203.0.113.99"), ALB_P384, ALB_PLAIN]
        ),
        f"lb/{DAY}123456789012_elasticloadbalancing_us-gov-west-1_net.api.c6e7_20270115T0705Z_cd.log.gz": "\n".join(
            [NLB_TLS10, NLB_TLS13_NO_KEX]
        ),
        # An ALB access log has no key exchange field and is not read.
        f"lb/{DAY}123456789012_elasticloadbalancing_us-gov-west-1_app.web.50dc_20270115T0705Z_10.0.0.5_ef.log.gz": "x",
    }
    fn = make_fn(objects=objects, ELB_LOG_BUCKET="elb-logs", ELB_LOG_PREFIXES='["lb"]')

    body = json.loads(fn.lambda_handler({}, CONTEXT)["body"])

    assert body["grades"] == {"FAIL": 2, "WARN": 2, "PASS": 0}
    assert body["elb_objects_read"] == 2 and body["elb_lines_unparsed"] == 0
    by_kex = {(f["ProductFields"]["tlsVersion"], f["ProductFields"]["keyExchange"]): f for f in _findings(fn)}
    p256 = by_kex[("TLSv1.2", "secp256r1")]
    assert p256["Compliance"]["Status"] == "FAILED"
    assert p256["ProductFields"]["connections"] == "2"
    assert "203.0.113.11" in p256["Description"] and "203.0.113.99" in p256["Description"]
    assert p256["Resources"][0] == {
        "Type": "AwsElbv2LoadBalancer",
        "Id": "arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188",
        "Partition": "aws-us-gov",
        "Region": "us-gov-west-1",
    }
    assert by_kex[("TLSv1.2", "secp384r1")]["Compliance"]["Status"] == "WARNING"
    assert by_kex[("tlsv10", "secp256r1")]["Compliance"]["Status"] == "FAILED"
    assert by_kex[("tlsv13", "-")]["Compliance"]["Status"] == "WARNING"
    assert by_kex[("tlsv10", "secp256r1")]["LastObservedAt"] == "2027-01-15T07:04:00Z"
    read = [c.kwargs["Key"] for c in fn.s3.get_object.call_args_list]
    assert not any("_app." in k and "conn_log_" not in k for k in read)


def test_old_alb_lines_take_the_load_balancer_from_the_object_name(make_fn):
    # Older ALB connection log lines end before tls_keyexchange and elb.
    old = "2027-01-15T07:00:00.000000Z 203.0.113.1 36280 443 TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 4.036 - - - Success TID_x"
    name = "conn_log_123456789012_elasticloadbalancing_us-gov-west-1_app.{}_20270115T0705Z_10.0.0.5_ab.log.gz"
    objects = {f"{DAY}{name.format(lb)}": old for lb in ("web.50dc6c495c0c9188", "api.1234567890abcdef")}
    fn = make_fn(objects=objects, ELB_LOG_BUCKET="elb-logs")
    fn.lambda_handler({}, CONTEXT)
    ids = sorted(f["Resources"][0]["Id"].split("loadbalancer/")[1] for f in _findings(fn))
    assert ids == ["app/api/1234567890abcdef", "app/web/50dc6c495c0c9188"]


def test_no_elb_objects_is_reported(make_fn):
    fn = make_fn(ELB_LOG_BUCKET="elb-logs", ELB_LOG_PREFIXES='["wrong"]')
    body = json.loads(fn.lambda_handler({}, CONTEXT)["body"])
    assert body["elb_objects_read"] == 0


def test_unparsed_lines_are_counted(make_fn):
    bad = "2027-01-15T07:00:00Z 'bad' line"
    objects = {f"{DAY}conn_log_1.log.gz": "\n".join([ALB_P256, bad, ""])}
    fn = make_fn(objects=objects, ELB_LOG_BUCKET="elb-logs")
    body = json.loads(fn.lambda_handler({}, CONTEXT)["body"])
    assert body["elb_lines_unparsed"] == 1 and body["grades"]["FAIL"] == 1


def test_too_many_elb_objects_fails_the_run(make_fn):
    objects = {f"{DAY}conn_log_{i}.log.gz": ALB_P256 for i in range(3)}
    fn = make_fn(objects=objects, ELB_LOG_BUCKET="elb-logs", MAX_ELB_LOG_OBJECTS="2")
    with pytest.raises(RuntimeError, match="max_elb_log_objects"):
        fn.lambda_handler({}, CONTEXT)
    fn.securityhub.batch_import_findings.assert_not_called()


def test_rejected_findings_fail_the_run(make_fn):
    fn = make_fn(cloudtrail=[{"principal": "p", "tlsDetails.tlsVersion": "TLSv1", "cipher": "AES128-SHA", "kex": "-", "calls": 1}])
    fn.securityhub.batch_import_findings.return_value = {"FailedCount": 1, "FailedFindings": [{"ErrorCode": "x"}]}
    with pytest.raises(RuntimeError, match="rejected 1"):
        fn.lambda_handler({}, CONTEXT)


def test_full_query_result_fails_the_run(make_fn):
    row = {"principal": "p", "tlsDetails.tlsVersion": "TLSv1.2", "cipher": "AES128-SHA", "kex": "-", "calls": 1}
    fn = make_fn(cloudtrail=[row] * 10_000)
    with pytest.raises(RuntimeError, match="Logs Insights maximum"):
        fn.lambda_handler({}, CONTEXT)


def test_failed_query_fails_the_run(make_fn):
    fn = make_fn()
    fn.logs.get_query_results.return_value = {"status": "Failed", "results": []}
    with pytest.raises(RuntimeError, match="Failed"):
        fn.lambda_handler({}, CONTEXT)


def test_query_running_near_the_timeout_is_stopped(make_fn):
    fn = make_fn()
    fn.logs.get_query_results.return_value = {"status": "Running", "results": []}
    fn.time.time.side_effect = itertools.count(NOW, 60)  # each poll a minute later
    context = SimpleNamespace(invoked_function_arn=CONTEXT.invoked_function_arn, get_remaining_time_in_millis=lambda: 300_000)
    with pytest.raises(RuntimeError, match="stopped it"):
        fn.lambda_handler({}, context)
    fn.logs.stop_query.assert_called_once_with(queryId="q")
    assert fn.logs.get_query_results.call_count == 3
    fn.securityhub.batch_import_findings.assert_not_called()


def test_imports_in_batches_of_100(make_fn):
    rows = [
        {"principal": f"p{i}", "tlsDetails.tlsVersion": "TLSv1.2", "cipher": "AES128-SHA", "kex": "-", "calls": 1}
        for i in range(250)
    ]
    fn = make_fn(cloudtrail=rows)
    fn.lambda_handler({}, CONTEXT)
    assert [len(c.kwargs["Findings"]) for c in fn.securityhub.batch_import_findings.call_args_list] == [100, 100, 50]
