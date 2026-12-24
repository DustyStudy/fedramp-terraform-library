"""Probe the GovCloud member-auditors proof stack and write the results as JSON.

Usage:
    terraform output -json probe > probe-inputs.json
    python probe.py probe-inputs.json [dev-profile] > govcloud-member-auditors-run.json

The profile defaults to govcloud-dev-admin (or PROBE_DEV_PROFILE). Every
client uses FIPS endpoints.

Read-back checks ask AWS what was created. Behavior checks: the burst actor
role makes 10 denied calls and 3 secret reads; the RDS and trust-policy
auditors are invoked; the burst detector is invoked every 2 minutes (up to
25 minutes: CloudTrail delivery to CloudWatch Logs takes 5-15) until it
reports the actor; then each topic's delivery to the capture queue is read.
One failed check never stops the others. Account IDs in the output are
replaced with placeholders.
"""

import json
import os
import pathlib
import re
import sys
import time

os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"  # before any client is built

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
profile = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("PROBE_DEV_PROFILE", "govcloud-dev-admin")
region = cfg["region"]
session = boto3.Session(profile_name=profile, region_name=region)
results = []
setup = {}


def client(name):
    return session.client(name)


def check(module, name, fn):
    """fn returns (passed, observed). An exception is a failed check."""
    try:
        passed, observed = fn()
    except Exception as exc:  # noqa: BLE001 - the error text is the evidence
        passed, observed = False, f"{type(exc).__name__}: {exc}"
    results.append({"module": module, "check": name, "passed": bool(passed), "observed": observed})


def attempt(fn):
    """Run a setup step; return its error text instead of raising."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


def rotating_cmk(key_id):
    kms = client("kms")
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    rotation = kms.get_key_rotation_status(KeyId=meta["KeyId"])["KeyRotationEnabled"]
    return meta["KeyManager"] == "CUSTOMER" and rotation, {"key_manager": meta["KeyManager"], "rotation": rotation}


def lambda_config(arn):
    def fn():
        conf = client("lambda").get_function_configuration(FunctionName=arn)
        seen = {
            "runtime": conf["Runtime"],
            # Only this one variable is read back; the rest stay out of the output.
            "fips_variable": conf.get("Environment", {}).get("Variables", {}).get("AWS_USE_FIPS_ENDPOINT"),
            "variables_cmk": bool(conf.get("KMSKeyArn")),
            "dlq": bool(conf.get("DeadLetterConfig", {}).get("TargetArn")),
            "arn_partition": conf["FunctionArn"].split(":")[1],
        }
        ok = seen["fips_variable"] == "true" and seen["arn_partition"] == "aws-us-gov" and seen["variables_cmk"] and seen["dlq"]
        return ok, seen
    return fn


def topic_key(topic_arn):
    def fn():
        key = client("sns").get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("KmsMasterKeyId")
        if not key:
            return False, {"kms_master_key": None}
        ok, seen = rotating_cmk(key)
        return ok, {"kms_master_key": "customer managed", **seen}
    return fn


def invoke(arn):
    response = client("lambda").invoke(FunctionName=arn, Payload=b"{}")
    body = json.loads(response["Payload"].read())
    if response.get("FunctionError"):
        raise RuntimeError(json.dumps(body)[:500])
    return body


def assumed(role_arn, name):
    creds = client("sts").assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def trust_of(role_arn):
    return client("iam").get_role(RoleName=role_arn.rsplit("/", 1)[-1])["Role"]["AssumeRolePolicyDocument"]


# --- read-back ----------------------------------------------------------------

for module, key in (("rds-access-auditor", "rds"), ("trust-policy-auditor", "tpa"), ("secret-access-burst-detector", "burst")):
    check(module, "Lambda is in aws-us-gov with FIPS on, a CMK for its variables and a DLQ", lambda_config(cfg[f"{key}_lambda"]))
    check(module, "SNS topic is encrypted with a rotating customer managed key", topic_key(cfg["topics"][key]))


def trail_state():
    ct = client("cloudtrail")
    trail = ct.describe_trails(trailNameList=[cfg["trail_arn"]])["trailList"][0]
    status = ct.get_trail_status(Name=cfg["trail_arn"])
    seen = {
        "IsLogging": status.get("IsLogging"),
        "LogFileValidationEnabled": trail.get("LogFileValidationEnabled"),
        "kms": bool(trail.get("KmsKeyId")),
        "log_group": (trail.get("CloudWatchLogsLogGroupArn") or "").split(":log-group:")[-1].removesuffix(":*"),
        "LatestCloudWatchLogsDeliveryError": status.get("LatestCloudWatchLogsDeliveryError"),
    }
    return seen["IsLogging"] and seen["log_group"] == cfg["trail_log_group"], seen


check("secret-access-burst-detector", "Source trail is logging to the log group the detector queries", trail_state)


def stale_role():
    statement = trust_of(cfg["stale_read_role_arn"])["Statement"][0]
    principal_arn = statement.get("Condition", {}).get("ArnEquals", {}).get("aws:PrincipalArn")
    name = cfg["stale_read_role_arn"].rsplit("/", 1)[-1]
    actions = client("iam").get_role_policy(RoleName=name, PolicyName="stale-access-read")["PolicyDocument"]["Statement"][0]["Action"]
    partition = cfg["stale_detector_role_arn"].split(":")[1]
    management_root = f"arn:{partition}:iam::{cfg['management_account_id']}:root"
    expected_actions = ["iam:GenerateCredentialReport", "iam:GetCredentialReport", "iam:GetRole", "iam:ListRoles", "iam:ListUserTags"]
    seen = {"trusted_principal": statement["Principal"], "principal_arn_condition": principal_arn, "actions": sorted(actions)}
    return (principal_arn == cfg["stale_detector_role_arn"] and statement["Principal"] == {"AWS": management_root}
            and sorted(actions) == expected_actions), seen


check("stale-account-detector", "Member role trusts only the management detector role and only reads IAM", stale_role)


def fixture_trusts():
    cross = trust_of(cfg["tpa_cross_account_role"])["Statement"][0]
    oidc = trust_of(cfg["tpa_oidc_role"])["Statement"][0]
    provider = client("iam").get_open_id_connect_provider(OpenIDConnectProviderArn=cfg["oidc_provider_arn"])
    seen = {
        "cross_account": {"principal": cross["Principal"], "condition": cross.get("Condition")},
        "oidc": {"principal": oidc["Principal"], "condition": oidc.get("Condition"), "provider_url": provider["Url"]},
    }
    return not cross.get("Condition") and not oidc.get("Condition"), seen


check("trust-policy-auditor", "Fixtures: cross-account role with no ExternalId, OIDC role with no aud/sub", fixture_trusts)

# --- behavior -----------------------------------------------------------------

queue = cfg["capture_queue_url"]
setup["purge"] = attempt(lambda: client("sqs").purge_queue(QueueUrl=queue) and "purged")
time.sleep(60)  # a purge takes up to 60 seconds; messages sent sooner can be lost

# 1. The burst actor makes calls its policy does not allow, then reads the secret.
started = time.time()


def burst_activity():
    actor = assumed(cfg["burst_actor_role_arn"], "ftlgov-burst-actor")
    calls = [
        lambda: actor.client("secretsmanager").list_secrets(),
        lambda: actor.client("sqs").list_queues(),
        lambda: actor.client("sns").list_topics(),
        lambda: actor.client("ec2").describe_instances(),
        lambda: actor.client("lambda").list_functions(),
    ]
    codes = []
    for call in calls * 2:
        try:
            call()
            codes.append("allowed")
        except ClientError as exc:
            codes.append(exc.response["Error"]["Code"])
    for _ in range(3):
        actor.client("secretsmanager").get_secret_value(SecretId=cfg["secret_id"])
    return {"denied_codes": sorted(set(codes)), "denied_calls": sum(c != "allowed" for c in codes), "secret_reads": 3}


setup["burst_activity"] = attempt(burst_activity)

bodies = {}


def rds_invoke():
    body = invoke(cfg["rds_lambda"])
    bodies["rds"] = body
    seen = {"counts": body["counts"], "accounts_scanned": body["accounts_scanned"], "errors": body["errors"], "findings": body["findings"][:10]}
    return body["accounts_scanned"] >= 1 and not body["errors"], seen


def rds_checks_on(db):
    return sorted({f["check"] for f in bodies["rds"]["findings"] if f["resource"].endswith(f":db:{db}")})


def rds_flags_weak():
    seen = rds_checks_on(cfg["weak_db"])
    return seen == ["iam-auth", "master-credentials", "transport"], {"checks_reported": seen}


def rds_clears_hardened():
    # It must exist, or "no findings" would prove nothing.
    status = client("rds").describe_db_instances(DBInstanceIdentifier=cfg["hardened_db"])["DBInstances"][0]["DBInstanceStatus"]
    seen = rds_checks_on(cfg["hardened_db"])
    return status == "available" and not seen, {"status": status, "checks_reported": seen}


def tpa_invoke():
    body = invoke(cfg["tpa_lambda"])
    bodies["tpa"] = body
    return body["accounts_scanned"] >= 1 and not body["errors"], {"counts": body["counts"], "accounts_scanned": body["accounts_scanned"], "errors": body["errors"]}


def tpa_flags(role_key, check_name):
    def fn():
        role = cfg[role_key]
        hits = [f for f in bodies["tpa"]["findings"] if f["resource"] == role and f["check"] == check_name]
        return bool(hits), hits or "no finding for this role"
    return fn


def tpa_ignores_in_org():
    hits = [f for f in bodies["tpa"]["findings"] if f["resource"] == cfg["tpa_cross_account_role"]]
    return not hits, hits or "no finding for this role"


check("rds-access-auditor", "Deployed Lambda audits RDS and IAM in dev without errors", rds_invoke)
check("rds-access-auditor", "The weak database is reported for its static password, missing IAM auth and optional TLS", rds_flags_weak)
check("rds-access-auditor", "The rds-postgres-hardened database is not reported", rds_clears_hardened)
check("trust-policy-auditor", "Deployed Lambda audits dev's trust policies", tpa_invoke)
check("trust-policy-auditor", "OIDC fixture role is reported (oidc-trust, no aud/sub)", tpa_flags("tpa_oidc_role", "oidc-trust"))
# Dev cannot list the organization's accounts, so the auditor turns its
# outside-the-org check off and has to say so (checked in the report below).
# The management stack proves the check itself.
check("trust-policy-auditor", "A role trusting an account inside the organization is not reported", tpa_ignores_in_org)


def burst_detects():
    tries = []
    while time.time() - started < 25 * 60:
        body = json.loads(invoke(cfg["burst_lambda"])["body"])
        tries.append({"after_s": int(time.time() - started), **body})
        if body["finding_count"]:
            return True, tries
        time.sleep(120)
    return False, tries


check("secret-access-burst-detector", "Deployed Lambda reports a finding after the actor's denied burst and secret reads (the capture-queue check below confirms it names the actor)", burst_detects)

# 2. Read what each topic delivered.
expected = set(cfg["topics"])
by_arn = {arn: name for name, arn in cfg["topics"].items()}
arrived = {}
deadline = time.time() + 300
while time.time() < deadline and not expected <= set(arrived):
    try:
        batch = client("sqs").receive_message(QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=10)
    except Exception as exc:  # noqa: BLE001
        setup["receive"] = f"{type(exc).__name__}: {exc}"
        continue
    for message in batch.get("Messages", []):
        envelope = json.loads(message["Body"])
        arrived.setdefault(by_arn.get(envelope.get("TopicArn"), "unknown"), []).append(envelope)
        client("sqs").delete_message(QueueUrl=queue, ReceiptHandle=message["ReceiptHandle"])


def delivered(topic, needles):
    def fn():
        envelopes = arrived.get(topic, [])
        if not envelopes:
            return False, "nothing delivered within 5 minutes"
        text = " ".join(f"{e.get('Subject') or ''} {e['Message']}" for e in envelopes)
        missing = [n for n in needles if n not in text]
        last = envelopes[-1]
        return not missing, {"messages": len(envelopes), "subject": last.get("Subject"), "missing": missing, "excerpt": last["Message"][:1200]}
    return fn


check("trust-policy-auditor", "Report naming the OIDC fixture reached the capture queue", delivered("tpa", [cfg["tpa_oidc_role"]]))
check("trust-policy-auditor", "The report says the outside-the-organization check was off, because dev cannot list the organization",
      delivered("tpa", ["trust in accounts outside the organization was not checked"]))
check("secret-access-burst-detector", "Finding naming the actor and the secret reached the capture queue",
      delivered("burst", ["ftlgov-burst-actor", "GetSecretValue"]))
check("rds-access-auditor", "Report naming the weak database reached the capture queue", delivered("rds", [f":db:{cfg['weak_db']}"]))

# --- output -------------------------------------------------------------------

out = json.dumps({
    "region": region,
    "setup": setup,
    "passed": sum(r["passed"] is True for r in results),
    "failed": sum(r["passed"] is False for r in results),
    "results": results,
}, indent=2, default=str)
for account, label in ((cfg["dev_account_id"], "<dev>"), (cfg["management_account_id"], "<management>"), (cfg["cross_account_fixture_id"], "<log_archive>")):
    out = out.replace(account, label)
print(re.sub(r"\b\d{12}\b", "<account>", out))
