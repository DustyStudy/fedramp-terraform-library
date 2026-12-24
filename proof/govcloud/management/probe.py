"""Probe the GovCloud organization proof stack and write the results as JSON.

Usage:
    terraform output -json probe > probe-inputs.json
    python probe.py probe-inputs.json > govcloud-management-run.json

Profiles default to govcloud-mgmt-admin, govcloud-security-admin and
govcloud-dev-admin; override with --management-profile, --security-profile
and --dev-profile, or PROBE_MANAGEMENT_PROFILE, PROBE_SECURITY_PROFILE and
PROBE_DEV_PROFILE. Every client uses FIPS endpoints.

Read-back checks ask AWS what was created. Behavior checks write one
synthetic root-usage event to the proof trail's log group, create GuardDuty
sample findings, invoke the four Lambdas, make three calls the NonProd SCPs
must deny (a DryRun, a delete of a rule that does not exist and an untag of a
tag that does not exist), then wait for each SNS topic to deliver to its
capture queue. One failed check never stops the others. Account IDs in the output are replaced with placeholders.
"""

import argparse
import datetime
import json
import os
import pathlib
import re
import sys
import time

os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"  # before any client is built

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("inputs")
parser.add_argument("--management-profile", default=os.environ.get("PROBE_MANAGEMENT_PROFILE", "govcloud-mgmt-admin"))
parser.add_argument("--security-profile", default=os.environ.get("PROBE_SECURITY_PROFILE", "govcloud-security-admin"))
parser.add_argument("--dev-profile", default=os.environ.get("PROBE_DEV_PROFILE", "govcloud-dev-admin"))
args = parser.parse_args()

cfg = json.loads(pathlib.Path(args.inputs).read_text(encoding="utf-8-sig"))
region = cfg["region"]
sessions = {
    "management": boto3.Session(profile_name=args.management_profile, region_name=region),
    "security": boto3.Session(profile_name=args.security_profile, region_name=region),
    "dev": boto3.Session(profile_name=args.dev_profile, region_name=region),
}
results = []


def client(name, account="management"):
    return sessions[account].client(name)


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


def rotating_cmk(key_id, account="management"):
    kms = client("kms", account)
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    rotation = kms.get_key_rotation_status(KeyId=meta["KeyId"])["KeyRotationEnabled"]
    return meta["KeyManager"] == "CUSTOMER" and rotation, {"key_manager": meta["KeyManager"], "rotation": rotation}


def topic_key(topic_arn, account="management"):
    key = client("sns", account).get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("KmsMasterKeyId")
    if not key:
        return False, {"kms_master_key": None}
    ok, seen = rotating_cmk(key, account)
    return ok, {"kms_master_key": "customer managed", **seen}


def statement_sids(policy_id):
    content = json.loads(client("organizations").describe_policy(PolicyId=policy_id)["Policy"]["Content"])
    return content, {s.get("Sid"): s for s in content["Statement"]}


def policy_targets(policy_id):
    pages = client("organizations").get_paginator("list_targets_for_policy").paginate(PolicyId=policy_id)
    return sorted(t["TargetId"] for page in pages for t in page["Targets"])


def error_of(fn):
    try:
        fn()
        return {"code": "none", "message": "call succeeded"}
    except ClientError as exc:
        return {"code": exc.response["Error"]["Code"], "message": exc.response["Error"].get("Message", "")[:400]}


# --- org-cloudtrail -----------------------------------------------------------


def trail_config():
    ct = client("cloudtrail")
    trail = ct.describe_trails(trailNameList=[cfg["trail_arn"]])["trailList"][0]
    status = ct.get_trail_status(Name=cfg["trail_arn"])
    selectors = ct.get_event_selectors(TrailName=cfg["trail_arn"])
    seen = {
        "IsOrganizationTrail": trail.get("IsOrganizationTrail"),
        "IsMultiRegionTrail": trail.get("IsMultiRegionTrail"),
        "LogFileValidationEnabled": trail.get("LogFileValidationEnabled"),
        "kms_key_matches": trail.get("KmsKeyId") == cfg["trail_kms_key_arn"],
        "cloudwatch_log_group": (trail.get("CloudWatchLogsLogGroupArn") or "").split(":log-group:")[-1].removesuffix(":*"),
        "sns_topic_matches": trail.get("SnsTopicARN") == cfg["management_topics"]["trail"],
        "IsLogging": status.get("IsLogging"),
        "LatestDeliveryError": status.get("LatestDeliveryError"),
        "LatestCloudWatchLogsDeliveryError": status.get("LatestCloudWatchLogsDeliveryError"),
        "LatestNotificationError": status.get("LatestNotificationError"),
        "LatestCloudWatchLogsDeliveryTime": status.get("LatestCloudWatchLogsDeliveryTime"),
        "event_selectors": selectors.get("EventSelectors") or selectors.get("AdvancedEventSelectors"),
    }
    ok = (
        seen["IsOrganizationTrail"] and seen["IsMultiRegionTrail"] and seen["LogFileValidationEnabled"]
        and seen["kms_key_matches"] and seen["cloudwatch_log_group"] == cfg["trail_log_group"]
        and seen["sns_topic_matches"] and seen["IsLogging"]
        and not seen["LatestDeliveryError"] and not seen["LatestCloudWatchLogsDeliveryError"]
    )
    return ok, seen


def bucket_hardening():
    s3 = client("s3")
    seen = {}
    for label, bucket in (("trail", cfg["trail_bucket"]), ("access_log", cfg["trail_access_log_bucket"])):
        pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
        sse = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
        policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
        tls_deny = any(
            st["Effect"] == "Deny" and st.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") in ("false", False)
            for st in policy["Statement"]
        )
        seen[label] = {"public_access_block": all(pab.values()), "versioning": versioning, "sse": sse["SSEAlgorithm"], "deny_insecure_transport": tls_deny}
    logging = s3.get_bucket_logging(Bucket=cfg["trail_bucket"]).get("LoggingEnabled", {})
    seen["trail"]["access_logging_to"] = "access_log bucket" if logging.get("TargetBucket") == cfg["trail_access_log_bucket"] else logging.get("TargetBucket")
    ok = all(v["public_access_block"] and v["versioning"] == "Enabled" and v["deny_insecure_transport"] for v in seen.values())
    return ok and seen["trail"]["sse"] == "aws:kms" and seen["trail"]["access_logging_to"] == "access_log bucket", seen


def trail_key():
    return rotating_cmk(cfg["trail_kms_key_arn"])


def trail_log_group():
    group = client("logs").describe_log_groups(logGroupNamePrefix=cfg["trail_log_group"])["logGroups"][0]
    streams = client("logs").describe_log_streams(logGroupName=cfg["trail_log_group"], orderBy="LastEventTime", descending=True, limit=1)["logStreams"]
    last = streams[0].get("lastEventTimestamp") if streams else None
    seen = {"retention_days": group.get("retentionInDays"), "kms": bool(group.get("kmsKeyId")), "last_event_minutes_ago": round((time.time() * 1000 - last) / 60000, 1) if last else None}
    return seen["kms"] and seen["retention_days"] == 1 and last is not None, seen


def trail_objects():
    pages = client("s3").get_paginator("list_objects_v2").paginate(Bucket=cfg["trail_bucket"], PaginationConfig={"MaxItems": 200})
    keys = [o["Key"] for page in pages for o in page.get("Contents", [])]
    log_files = [k for k in keys if "/CloudTrail/" in k]
    digests = [k for k in keys if "/CloudTrail-Digest/" in k]
    return bool(log_files), {"log_files_seen": len(log_files), "digest_files_seen": len(digests), "sample_key_suffix": log_files[0].rsplit("/", 1)[-1] if log_files else None}


check("org-cloudtrail", "Organization trail is logging, multi-region, validated, KMS-encrypted, and delivers to its log group and topic", trail_config)
check("org-cloudtrail", "Both log buckets block public access, are versioned and deny non-TLS requests; the trail bucket uses KMS and logs access", bucket_hardening)
check("org-cloudtrail", "Trail key is customer managed with rotation on", trail_key)
check("org-cloudtrail", "CloudWatch log group is KMS-encrypted, keeps 1 day, and receives events", trail_log_group)
check("org-cloudtrail", "Log files have landed in the trail bucket", trail_objects)

# --- logging-monitoring -------------------------------------------------------


def cis_alarms():
    logs, cw = client("logs"), client("cloudwatch")
    filters = [f for page in logs.get_paginator("describe_metric_filters").paginate(logGroupName=cfg["trail_log_group"]) for f in page["metricFilters"]]
    metrics = {t["metricName"] for f in filters for t in f["metricTransformations"]}
    alarms = [a for page in cw.get_paginator("describe_alarms").paginate(AlarmNamePrefix="cis-") for a in page["MetricAlarms"]]
    topic = cfg["management_topics"]["cis"]
    wired = [a["AlarmName"] for a in alarms if a.get("MetricName") in metrics and topic in a.get("AlarmActions", [])]
    seen = {"metric_filters": len(filters), "cis_alarms": len(alarms), "alarms_on_filters_notifying_topic": len(wired)}
    return len(filters) >= 16 and len(wired) == len(alarms) == len(filters), seen


check("logging-monitoring", "Every CIS metric filter on the trail's log group has an alarm that notifies the topic", cis_alarms)
check("logging-monitoring", "Alarm topic is encrypted with a rotating customer managed key", lambda: topic_key(cfg["management_topics"]["cis"]))

# --- weak-tls-traffic-detector ------------------------------------------------


def tls_config():
    name = cfg["tls_lambda"].split(":")[-1]
    fn = client("lambda").get_function(FunctionName=name)
    conf = fn["Configuration"]
    rule = client("events").describe_rule(Name=name.removesuffix("-detect") + "-schedule")
    group = client("logs").describe_log_groups(logGroupNamePrefix=f"/aws/lambda/{name}")["logGroups"][0]
    env = conf.get("Environment", {}).get("Variables", {})
    seen = {
        "runtime": conf["Runtime"],
        "tracing": conf.get("TracingConfig", {}).get("Mode"),
        "fips_env": env.get("AWS_USE_FIPS_ENDPOINT"),
        "reads_log_group": cfg["trail_log_group"] in json.dumps(env),
        "reserved_concurrency": fn.get("Concurrency", {}).get("ReservedConcurrentExecutions"),
        "schedule_state": rule["State"],
        "own_log_group_kms": bool(group.get("kmsKeyId")),
    }
    return seen["tracing"] == "Active" and seen["reads_log_group"] and seen["own_log_group_kms"] and seen["schedule_state"] == "DISABLED", seen


check("weak-tls-traffic-detector", "Lambda is traced, reads the trail's log group, logs with KMS; its schedule is off as configured", tls_config)
check("weak-tls-traffic-detector", "Failure-alarm topic is encrypted with a rotating customer managed key", lambda: topic_key(cfg["management_topics"]["tls"]))

# --- org-governance and org-scp-boundary: read-back ---------------------------


def governance_policy():
    content, sids = statement_sids(cfg["workload_perimeter_scp"])
    targets = policy_targets(cfg["workload_perimeter_scp"])
    exempt_ok = all(
        sorted(sids[s]["Condition"]["ArnNotLike"]["aws:PrincipalArn"]) == sorted(cfg["exempt_principal_arns"])
        for s in ("DenyDirectInternetGateways", "DenyLocalIAMUsersAndAccessKeys", "DenyBypassOrDeleteObjectLock")
    )
    seen = {"statements": sorted(sids), "targets": targets, "exemptions_match": exempt_ok, "ai_opt_out_policy": cfg["ai_opt_out_policy"], "backup_policy": cfg["backup_policy"]}
    ok = targets == [cfg["nonprod_ou_id"]] and exempt_ok and len(sids) == 4 and not cfg["ai_opt_out_policy"] and not cfg["backup_policy"]
    return ok, seen


def boundary_policy():
    content, sids = statement_sids(cfg["boundary_scp"])
    targets = policy_targets(cfg["boundary_scp"])
    exempt_ok = all(
        sorted(sids[s]["Condition"]["ArnNotLike"]["aws:PrincipalArn"]) == sorted(cfg["exempt_principal_arns"])
        for s in ("DenyDisablingSecurityServices", "DenySecurityKeyPolicyChanges", "DenyModifyingAccountBaseline", "DenyMfaRemovalWithoutMfa")
    )
    regions = sids["DenyUnapprovedRegions"]["Condition"]["StringNotEquals"]["aws:RequestedRegion"]
    seen = {"statements": sorted(sids), "targets": targets, "exemptions_match": exempt_ok, "approved_regions": regions}
    return targets == [cfg["nonprod_ou_id"]] and exempt_ok and all(r.startswith("us-gov-") for r in regions), seen


def nonprod_quota():
    attached = client("organizations").list_policies_for_target(TargetId=cfg["nonprod_ou_id"], Filter="SERVICE_CONTROL_POLICY")["Policies"]
    names = sorted(p["Name"] for p in attached)
    return len(names) <= 10, {"attached": names}  # SCP quota: 10 per target


check("org-governance", "Perimeter SCP is attached to the NonProd OU only, with the pipeline and AccountAdmin exemptions; no AI opt-out or Backup policy in GovCloud", governance_policy)
check("org-scp-boundary", "Boundary SCP is attached to the NonProd OU only, with the same exemptions and GovCloud-only regions", boundary_policy)
check("org-governance, org-scp-boundary", "NonProd OU stays within the 10-SCP quota", nonprod_quota)

# --- guardduty-org and security-hub-org: read-back ----------------------------


def guardduty_admin():
    admins = client("guardduty").list_organization_admin_accounts()["AdminAccounts"]
    return any(a["AdminAccountId"] == cfg["security_account_id"] and a["AdminStatus"] == "ENABLED" for a in admins), admins


FOUNDATIONAL = {"CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS"}


def guardduty_detector():
    gd = client("guardduty", "security")
    detector = gd.get_detector(DetectorId=cfg["guardduty_detector_id"])
    org = gd.describe_organization_configuration(DetectorId=cfg["guardduty_detector_id"])
    features = {f["Name"]: f["Status"] for f in detector.get("Features", [])}
    org_features = {f["Name"]: f["AutoEnable"] for f in org.get("Features", [])}
    seen = {"status": detector["Status"], "features": features, "org_auto_enable_members": org.get("AutoEnableOrganizationMembers"), "org_features": org_features}
    expected = {"S3_DATA_EVENTS", "EKS_AUDIT_LOGS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS", "LAMBDA_NETWORK_LOGS", "RUNTIME_MONITORING"}
    ok = (
        detector["Status"] == "ENABLED"
        and seen["org_auto_enable_members"] == "NONE"
        and expected <= set(features)
        # CLOUD_TRAIL, DNS_LOGS and FLOW_LOGS are GuardDuty's foundational sources and cannot be turned off.
        and {v for k, v in features.items() if k not in FOUNDATIONAL} == {"DISABLED"}
        and expected <= set(org_features)
        and set(org_features.values()) == {"NONE"}
    )
    return ok, seen


def guardduty_route():
    events = client("events", "security")
    targets = events.list_targets_by_rule(Rule="guardduty-findings-to-sns")["Targets"]
    pattern = json.loads(events.describe_rule(Name="guardduty-findings-to-sns")["EventPattern"])
    key_ok, key_seen = topic_key(cfg["security_topics"]["guardduty"], "security")
    seen = {"targets_topic": [t["Arn"] == cfg["security_topics"]["guardduty"] for t in targets], "pattern": pattern, **key_seen}
    return key_ok and seen["targets_topic"] == [True], seen


def securityhub_admin():
    admins = client("securityhub").list_organization_admin_accounts()["AdminAccounts"]
    return any(a["AccountId"] == cfg["security_account_id"] and a["Status"] == "ENABLED" for a in admins), admins


def securityhub_config():
    sh = client("securityhub", "security")
    hub = sh.describe_hub()
    standards = [s for page in sh.get_paginator("get_enabled_standards").paginate() for s in page["StandardsSubscriptions"]]
    org = sh.describe_organization_configuration()
    seen = {
        "hub": hub["HubArn"].split(":")[2],
        "standards": {s["StandardsArn"].split(":standards/")[-1]: s["StandardsStatus"] for s in standards},
        "AutoEnable": org.get("AutoEnable"),
        "AutoEnableStandards": org.get("AutoEnableStandards"),
        "ConfigurationType": org.get("OrganizationConfiguration", {}).get("ConfigurationType"),
    }
    ok = seen["standards"] == {"nist-800-53/v/5.0.0": "READY"} and seen["ConfigurationType"] == "LOCAL" and seen["AutoEnableStandards"] == "NONE"
    return ok, seen


def security_recorder():
    status = client("config", "security").describe_configuration_recorder_status(ConfigurationRecorderNames=[cfg["config_recorder"]])["ConfigurationRecordersStatus"][0]
    seen = {"recording": status["recording"], "last_status": status.get("lastStatus")}
    return seen["recording"] and seen["last_status"] == "SUCCESS", seen


def nist_controls_evaluated():
    # Security Hub starts a new standard's checks within about two hours.
    page = client("securityhub", "security").get_findings(
        Filters={
            "ProductName": [{"Value": "Security Hub", "Comparison": "EQUALS"}],
            "ComplianceAssociatedStandardsId": [{"Value": "standards/nist-800-53/v/5.0.0", "Comparison": "EQUALS"}],
        },
        MaxResults=100,
    )["Findings"]
    statuses = [f.get("Compliance", {}).get("Status") for f in page]
    seen = {"control_findings_first_page": len(page), "statuses": {str(s): statuses.count(s) for s in set(statuses)}}
    return "PASSED" in statuses or "FAILED" in statuses, seen


def password_policy():
    p = client("iam", "security").get_account_password_policy()["PasswordPolicy"]
    seen = {k: p.get(k) for k in ("MinimumPasswordLength", "PasswordReusePrevention", "ExpirePasswords", "AllowUsersToChangePassword", "HardExpiry")}
    return p["MinimumPasswordLength"] >= 15 and p.get("PasswordReusePrevention") == 24 and not p["ExpirePasswords"] and p["AllowUsersToChangePassword"], seen


check("guardduty-org", "Security account is the GuardDuty delegated administrator", guardduty_admin)
check("guardduty-org", "Detector is on with every paid protection off, and members are not auto-enabled", guardduty_detector)
check("guardduty-org", "Medium+ findings route to a topic encrypted with a rotating customer managed key", guardduty_route)
check("security-hub-org", "Security account is the Security Hub delegated administrator", securityhub_admin)
check("security-hub-org", "Security Hub is on with NIST SP 800-53 Rev5 only, READY, and LOCAL configuration", securityhub_config)
check("security-hub-org", "NIST SP 800-53 controls are evaluated: control findings carry PASSED or FAILED", nist_controls_evaluated)
check("config-conformance-pack", "In security, the recorder behind Security Hub is recording without errors", security_recorder)
check("iam-password-policy", "Security account password policy follows NIST SP 800-63B-4", password_policy)

# --- behavior -----------------------------------------------------------------

now = datetime.datetime.now(datetime.timezone.utc)
queues = {"management": cfg["capture_queue_url"], "security": cfg["security_capture_url"]}
setup = {}
for account, url in queues.items():
    setup[f"purge_{account}"] = attempt(lambda a=account, u=url: client("sqs", a).purge_queue(QueueUrl=u) and "purged")
time.sleep(60)  # a purge takes up to 60 seconds; messages sent sooner can be lost

# 1. A synthetic root-usage event in the proof trail's log group should trip
#    cis-root-account-usage. The stream name marks it as synthetic.
stream = f"ftlproof-synthetic-{int(now.timestamp())}"
setup["synthetic_event"] = attempt(lambda: (
    client("logs").create_log_stream(logGroupName=cfg["trail_log_group"], logStreamName=stream),
    client("logs").put_log_events(
        logGroupName=cfg["trail_log_group"],
        logStreamName=stream,
        logEvents=[{
            "timestamp": int(time.time() * 1000),
            "message": json.dumps({"eventType": "AwsApiCall", "eventName": "ProofProbe", "userIdentity": {"type": "Root"}}),
        }],
    ),
) and "written")

# 2. GuardDuty sample findings of a high-severity type should reach the topic.
setup["guardduty_sample"] = attempt(lambda: client("guardduty", "security").create_sample_findings(
    DetectorId=cfg["guardduty_detector_id"], FindingTypes=["CryptoCurrency:EC2/BitcoinTool.B!DNS"]
) and "created")


def invoke(arn):
    response = client("lambda").invoke(FunctionName=arn, Payload=b"{}")
    body = json.loads(response["Payload"].read())
    if response.get("FunctionError"):
        raise RuntimeError(json.dumps(body)[:500])
    return body


lambda_bodies = {}


def tls_invoke():
    body = invoke(cfg["tls_lambda"])
    detail = json.loads(body["body"])
    lambda_bodies["tls"] = detail
    return body["statusCode"] == 200, detail


def tls_graded():
    detail = lambda_bodies["tls"]
    return sum(detail["grades"].values()) > 0, {"grades": detail["grades"], "note": "CloudTrail records with tlsDetails in the last query_window_hours"}


def tls_findings():
    detail = lambda_bodies["tls"]
    if not detail["finding_count"]:
        return True, "no FAIL or WARN observations, so nothing to import"
    # Imported findings take up to a minute or two to become readable.
    for _ in range(12):
        found = client("securityhub").get_findings(Filters={"GeneratorId": [{"Value": "weak-tls-traffic-detector", "Comparison": "EQUALS"}]}, MaxResults=20)["Findings"]
        if found:
            break
        time.sleep(10)
    return bool(found), {"imported": len(found), "titles": sorted({f["Title"] for f in found})[:5]}


def idc_invoke():
    detail = json.loads(invoke(cfg["idc_lambda"])["body"])
    lambda_bodies["idc"] = detail
    # Counts only: the full body can name Identity Center users.
    return detail["permission_sets_not_finished"] == 0, {k: v for k, v in detail.items() if isinstance(v, (int, float, bool))}


def stale_invoke():
    body = invoke(cfg["stale_lambda"])
    lambda_bodies["stale"] = body
    seen = {"counts": body["counts"], "accounts_scanned": body["accounts_scanned"], "errors": body["errors"], "not_checked": body["not_checked"]}
    # management (own IAM) plus dev through the member role
    return body["accounts_scanned"] >= 2 and not body["errors"] and not any("member_role_name" in n for n in body["not_checked"]), seen


def tpa_invoke():
    body = invoke(cfg["tpa_lambda"])
    lambda_bodies["tpa"] = body
    return body["accounts_scanned"] >= 1 and not body["errors"], {"counts": body["counts"], "accounts_scanned": body["accounts_scanned"], "errors": body["errors"]}


def tpa_outside_org():
    hits = [f for f in lambda_bodies["tpa"]["findings"] if f["resource"] == cfg["tpa_outside_org_role"] and f["check"] == "cross-account-trust"]
    # Severity and reason only: the detail names the outside account.
    seen = [{"severity": f["severity"], "no_external_id": "no sts:ExternalId" in f["detail"]} for f in hits]
    return any(s["severity"] == "HIGH" and s["no_external_id"] for s in seen), seen or "no finding for this role"


check("trust-policy-auditor", "Deployed Lambda audits management's trust policies without errors", tpa_invoke)
check("trust-policy-auditor", "A role trusting an account outside the organization with no ExternalId is reported (cross-account-trust, HIGH)", tpa_outside_org)
check("weak-tls-traffic-detector", "Deployed Lambda queries the trail's log group in GovCloud and returns grades", tls_invoke)
check("weak-tls-traffic-detector", "At least one CloudTrail TLS observation was graded", tls_graded)
check("weak-tls-traffic-detector", "FAIL and WARN observations are imported into Security Hub", tls_findings)
check("identity-center-access-auditor", "Deployed Lambda audits every permission set in the Identity Center instance", idc_invoke)
check("stale-account-detector", "Deployed Lambda reads IAM in management and, through the member role, in dev", stale_invoke)

# 3. The NonProd SCPs deny a role they do not exempt and allow the exempt
#    AccountAdmin role. None of the calls changes anything.


def probe_role_session():
    creds = client("sts").assume_role(RoleArn=cfg["scp_probe_role_arn"], RoleSessionName="ftlproof-scp-probe")["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def igw_dry_run(session):
    return error_of(lambda: session.client("ec2").create_internet_gateway(DryRun=True))


def delete_absent_rule(session):
    return error_of(lambda: session.client("config").delete_config_rule(ConfigRuleName="ftlproof-absent-rule"))


DENIED = ("UnauthorizedOperation", "AccessDenied", "AccessDeniedException")


def scp_denied(seen):
    # An IAM, trust or session failure must not count: require the SCP wording.
    return seen["code"] in DENIED and "service control polic" in seen["message"].lower()


def governance_denies():
    seen = igw_dry_run(probe_role_session())
    return scp_denied(seen), {"non_exempt_role": seen, "why_only_this_scp": "the role's own policy allows the call and no other org SCP covers ec2:CreateInternetGateway"}


def governance_exempts():
    seen = igw_dry_run(sessions["dev"])
    return seen["code"] == "DryRunOperation", {"dev_account_admin": seen}


def boundary_denies():
    seen = delete_absent_rule(probe_role_session())
    return scp_denied(seen), {"non_exempt_role": seen, "why_only_this_scp": "the role's own policy allows the call and no other org SCP covers config:DeleteConfigRule"}


def boundary_exempts():
    seen = delete_absent_rule(sessions["dev"])
    return seen["code"] == "NoSuchConfigRuleException", {"dev_account_admin": seen}


def untag_absent(session):
    return error_of(lambda: session.client("kms").untag_resource(KeyId=cfg["scp_probe_key_arn"], TagKeys=["ftlproof-absent-tag"]))


def key_tag_denies():
    seen = untag_absent(probe_role_session())
    return scp_denied(seen), {"non_exempt_role": seen}


def key_tag_exempts():
    seen = untag_absent(sessions["dev"])
    return seen["code"] == "none", {"dev_account_admin": seen}


check("org-scp-boundary", "In dev, a non-exempt role is denied kms:UntagResource on a key tagged fedramp:security=true", key_tag_denies)
check("org-scp-boundary", "In dev, the exempt AccountAdmin role may make the same call", key_tag_exempts)
check("org-governance", "In dev, a non-exempt role is denied ec2:CreateInternetGateway (DryRun)", governance_denies)
check("org-governance", "In dev, the exempt AccountAdmin role is not denied (DryRunOperation)", governance_exempts)
check("org-scp-boundary", "In dev, a non-exempt role is denied config:DeleteConfigRule", boundary_denies)
check("org-scp-boundary", "In dev, the exempt AccountAdmin role reaches Config (NoSuchConfigRule, not AccessDenied)", boundary_exempts)

# Wait for each topic to deliver. The CIS alarm evaluates a 5 minute period,
# GuardDuty sends sample findings to EventBridge within about 5 minutes, and
# CloudTrail notifies once per log file.
expected = {("management", t) for t in cfg["management_topics"] if t != "tls"} | {("security", t) for t in cfg["security_topics"]}
arrived = {}
by_arn = {arn: (account, name) for account, key in (("management", "management_topics"), ("security", "security_topics")) for name, arn in cfg[key].items()}
deadline = time.time() + 900
while time.time() < deadline and not expected <= set(arrived):
    for account, url in queues.items():
        try:
            batch = client("sqs", account).receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=10)
        except Exception as exc:  # noqa: BLE001
            setup[f"receive_{account}"] = f"{type(exc).__name__}: {exc}"
            continue
        for message in batch.get("Messages", []):
            envelope = json.loads(message["Body"])
            source = by_arn.get(envelope.get("TopicArn"), (account, "unknown"))
            arrived.setdefault(source, []).append(envelope)
            client("sqs", account).delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])


def delivered(account, topic, needle):
    def fn():
        envelopes = arrived.get((account, topic), [])
        if not envelopes:
            return False, "nothing delivered within 15 minutes"
        for envelope in envelopes:
            text = f"{envelope.get('Subject') or ''} {envelope['Message']}"
            if needle in text:
                # Subject and size only: report bodies can name users or emails.
                return True, {"subject": envelope.get("Subject"), "message_chars": len(envelope["Message"])}
        return False, {"messages": len(envelopes), "subjects": sorted({str(e.get("Subject")) for e in envelopes})[:5]}
    return fn


def idc_delivered():
    detail = lambda_bodies.get("idc")
    if detail is None:
        return False, "the Lambda did not run"
    if detail["over_privileged_permission_set_count"] or detail["direct_user_assignment_count"]:
        return delivered("management", "idc", "Identity Center audit")()
    return ("management", "idc") not in arrived, "no findings, so no report expected"


check("org-cloudtrail", "CloudTrail publishes log-file notifications to the KMS-encrypted topic", delivered("management", "trail", "s3ObjectKey"))
check("logging-monitoring", "The root-usage event raises cis-root-account-usage and the KMS-encrypted topic delivers it", delivered("management", "cis", "cis-root-account-usage"))
check("identity-center-access-auditor", "The report is published to the auditor's KMS-encrypted topic", idc_delivered)
def stale_delivered():
    # The handler publishes only when it has findings, errors or unchecked items.
    body = lambda_bodies.get("stale") or {}
    detail = json.loads(body["body"]) if isinstance(body.get("body"), str) else body
    if not any(detail.get("counts", {}).values()) and not detail.get("errors") and not detail.get("not_checked"):
        return None, {"not_expected": "no stale identities, errors or unchecked items, so nothing is published", "counts": detail.get("counts")}
    return delivered("management", "stale", "Stale access:")()


check("stale-account-detector", "The report is published to the detector's KMS-encrypted topic", stale_delivered)
check("trust-policy-auditor", "The report naming the outside-the-organization role reaches the capture queue", delivered("management", "tpa", "ftlproof-tpa-outside-org"))
check("guardduty-org", "A high-severity sample finding is routed to the KMS-encrypted findings topic", delivered("security", "guardduty", "CryptoCurrency:EC2/BitcoinTool.B!DNS"))

report = {
    "run_at": now.isoformat(timespec="seconds"),
    "partition": "aws-us-gov",
    "region": region,
    "passed": sum(r["passed"] for r in results),
    "total": len(results),
    "setup": setup,
    "results": results,
}
text = json.dumps(report, indent=2, default=str)
placeholders = {cfg["management_account_id"]: "111111111111", cfg["security_account_id"]: "222222222222", cfg["dev_account_id"]: "333333333333"}
for real, fake in placeholders.items():
    text = text.replace(real, fake)
text = re.sub(r"o-[a-z0-9]{10,32}", "o-exampleorgid", text)
print(text)
sys.exit(0 if report["passed"] == report["total"] else 1)
