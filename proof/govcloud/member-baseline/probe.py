"""Probe the GovCloud member-baseline proof stack and write the results as JSON.

Usage:
    terraform output -json probe > probe-inputs.json
    python probe.py probe-inputs.json [profile] > govcloud-member-baseline-run.json

The profile defaults to govcloud-dev-admin (or PROBE_DEV_PROFILE). Every
client uses FIPS endpoints.

Read-back checks ask AWS what was created. Behavior checks test the
EventBridge rule patterns against sample events (TestEventPattern), run the
conformance pack's rules once, and publish one test message to each SNS
topic, then wait for it in the capture queue. GuardDuty and Security Hub are
off in dev and EventBridge will not accept events with an aws.* source, so
the rules' own delivery is shown through pattern match, target and key
policy here; member-dataplane shows a live finding arriving. Two roles that
IAM allows to make no-op calls show the developer boundary and the backup
protection denying them. One failed check never stops the others.
Account IDs in the output are replaced with a placeholder.
"""

import json
import os
import pathlib
import sys
import time
import uuid

os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"  # before any client is built

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

if len(sys.argv) < 2:
    sys.exit(__doc__)
cfg = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8-sig"))
profile = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("PROBE_DEV_PROFILE", "govcloud-dev-admin")
region = cfg["region"]
account = cfg["dev_account_id"]
session = boto3.Session(profile_name=profile, region_name=region)
_clients = {}
results = []
setup = {}


def client(name):
    if name not in _clients:
        _clients[name] = session.client(name)
    return _clients[name]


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


def assumed(role_arn):
    creds = client("sts").assume_role(RoleArn=role_arn, RoleSessionName="ftlgov-probe")["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def outcome(fn):
    try:
        fn()
        return "allowed"
    except ClientError as exc:
        return f"{exc.response['Error']['Code']}: {exc.response['Error'].get('Message', '')[:400]}"


def rotating_cmk(key_id):
    kms = client("kms")
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    rotation = kms.get_key_rotation_status(KeyId=meta["KeyId"])["KeyRotationEnabled"]
    ok = meta["KeyManager"] == "CUSTOMER" and meta["KeyState"] == "Enabled" and rotation
    return ok, {"key_manager": meta["KeyManager"], "state": meta["KeyState"], "rotation": rotation}


def cmk_check(get_key):
    def fn():
        return rotating_cmk(get_key())
    return fn


def key_policy_allows_service(key_id, service):
    policy = json.loads(client("kms").get_key_policy(KeyId=key_id, PolicyName="default")["Policy"])
    for statement in policy["Statement"]:
        principal = statement.get("Principal", {})
        services = principal.get("Service", []) if isinstance(principal, dict) else []
        services = [services] if isinstance(services, str) else services
        if statement.get("Effect") == "Allow" and service in services:
            return True, {"sid": statement.get("Sid"), "actions": statement.get("Action")}
    return False, f"no Allow statement for {service}"


def topic_key(topic_arn):
    return client("sns").get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("KmsMasterKeyId")


def bucket_name(arn):
    return arn.split(":::")[-1]


def bucket_hardening(bucket, want_kms):
    s3 = client("s3")
    enc = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]["ApplyServerSideEncryptionByDefault"]
    pab = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    versioning = s3.get_bucket_versioning(Bucket=bucket).get("Status")
    logging = s3.get_bucket_logging(Bucket=bucket).get("LoggingEnabled", {}).get("TargetBucket")
    policy = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    tls_deny = any(
        st.get("Effect") == "Deny" and st.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") in ("false", False)
        for st in policy["Statement"]
    )
    seen = {
        "sse": enc["SSEAlgorithm"],
        "kms_key_matches": enc.get("KMSMasterKeyID") == want_kms if want_kms else None,
        "public_access_block": pab,
        "versioning": versioning,
        "access_log_bucket": logging,
        "tls_deny": tls_deny,
    }
    ok = enc["SSEAlgorithm"] == "aws:kms" and all(pab.values()) and versioning == "Enabled" and bool(logging) and tls_deny
    if want_kms:
        ok = ok and seen["kms_key_matches"]
    return ok, seen


def rule_targets_topic(rule, topic_arn):
    events = client("events")
    state = events.describe_rule(Name=rule)["State"]
    targets = [t["Arn"] for t in events.list_targets_by_rule(Rule=rule)["Targets"]]
    return state == "ENABLED" and topic_arn in targets, {"state": state, "targets_topic": topic_arn in targets}


def pattern_matches(rule, event):
    pattern = client("events").describe_rule(Name=rule)["EventPattern"]
    return client("events").test_event_pattern(EventPattern=pattern, Event=json.dumps(event))["Result"]


def sample_event(source, detail_type, detail):
    return {
        "version": "0", "id": str(uuid.uuid4()), "detail-type": detail_type, "source": source,
        "account": account, "time": "2026-12-06T00:00:00Z", "region": region, "resources": [], "detail": detail,
    }


# --- account-baseline ---------------------------------------------------------


def account_pab():
    pab = client("s3control").get_public_access_block(AccountId=account)["PublicAccessBlockConfiguration"]
    return all(pab.values()), pab


def ebs_default():
    ec2 = client("ec2")
    enabled = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    key = ec2.get_ebs_default_kms_key_id()["KmsKeyId"]
    key_arn = client("kms").describe_key(KeyId=key)["KeyMetadata"]["Arn"]
    return enabled and key_arn == cfg["ebs_kms_key_arn"], {"enabled": enabled, "default_key_is_module_cmk": key_arn == cfg["ebs_kms_key_arn"]}


def password_policy():
    p = client("iam").get_account_password_policy()["PasswordPolicy"]
    ok = (
        # Module defaults follow NIST SP 800-63B-4: length and reuse, no composition rules, no expiry.
        p["MinimumPasswordLength"] >= 15 and p.get("PasswordReusePrevention", 0) >= 24
        and not any(p[k] for k in ("RequireUppercaseCharacters", "RequireLowercaseCharacters", "RequireNumbers", "RequireSymbols"))
        and not p["ExpirePasswords"]
    )
    return ok, p


def backup_vault():
    name = cfg["backup_vault_arn"].split(":")[-1]
    vault = client("backup").describe_backup_vault(BackupVaultName=name)
    ok, seen = rotating_cmk(vault["EncryptionKeyArn"])
    return ok and not vault.get("Locked"), {"vault": name, "locked": vault.get("Locked"), **seen}


def backup_protected():
    # Both calls change nothing: the key's current policy, and a recovery
    # point that does not exist.
    name = cfg["backup_vault_arn"].split(":")[-1]
    key = client("backup").describe_backup_vault(BackupVaultName=name)["EncryptionKeyArn"]
    role = assumed(cfg["backup_probe_role_arn"])
    policy = role.client("kms").get_key_policy(KeyId=key, PolicyName="default")["Policy"]
    absent = f"arn:{cfg['partition']}:ec2:{region}::snapshot/snap-00000000000000000"

    def put_policy(s):
        return outcome(lambda: s.client("kms").put_key_policy(KeyId=key, PolicyName="default", Policy=policy))

    def delete_point(s):
        return outcome(lambda: s.client("backup").delete_recovery_point(BackupVaultName=name, RecoveryPointArn=absent))

    seen = {
        "other_role_put_key_policy": put_policy(role), "exempt_role_put_key_policy": put_policy(session),
        "other_role_delete_recovery_point": delete_point(role), "exempt_role_delete_recovery_point": delete_point(session),
    }
    ok = (
        all("AccessDenied" in seen[f"other_role_{c}"] and "resource-based policy" in seen[f"other_role_{c}"]
            for c in ("put_key_policy", "delete_recovery_point"))
        and seen["exempt_role_put_key_policy"] == "allowed" and "AccessDenied" not in seen["exempt_role_delete_recovery_point"]
    )
    return ok, seen


def default_sg_closed():
    groups = client("ec2").describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    seen = {g["VpcId"]: {"ingress": len(g["IpPermissions"]), "egress": len(g["IpPermissionsEgress"])} for g in groups}
    vpc = client("ec2").describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"]
    default = vpc[0]["VpcId"] if vpc else None
    return default in seen and seen[default] == {"ingress": 0, "egress": 0}, {"default_vpc_sg": seen.get(default)}


check("account-baseline", "Account S3 public access block has all four settings on", account_pab)
check("account-baseline", "EBS encryption by default is on with the module CMK as default key", ebs_default)
check("account-baseline", "EBS CMK is customer managed with rotation on", cmk_check(lambda: cfg["ebs_kms_key_arn"]))
check("account-baseline", "IAM password policy: length >= 15, reuse >= 24, no composition rules or expiry (800-63B-4)", password_policy)
check("account-baseline", "Backup vault uses a rotating CMK and has no Vault Lock", backup_vault)
check("account-baseline", "A role that is not exempt cannot change the backup key's policy or delete a recovery point; the exempt role can", backup_protected)
check("account-baseline", "Default VPC's default security group has no rules", default_sg_closed)

# --- iam-access-control -------------------------------------------------------


def analyzer(arn, want_type):
    def fn():
        name = arn.split("/")[-1]
        a = client("accessanalyzer").get_analyzer(analyzerName=name)["analyzer"]
        return a["status"] == "ACTIVE" and a["type"] == want_type, {"name": name, "type": a["type"], "status": a["status"]}
    return fn


def unused_analyzer_absent(name):
    # enable_unused_access_analyzer = false: the output is null and no
    # ACCOUNT_UNUSED_ACCESS analyzer with the module's name exists.
    def fn():
        names = [a["name"] for a in client("accessanalyzer").get_paginator("list_analyzers")
                 .paginate(type="ACCOUNT_UNUSED_ACCESS").build_full_result()["analyzers"]]
        output = cfg["unused_access_analyzer"]
        return output is None and name not in names, {"output": output, "unused_access_analyzers": names}
    return fn


def simulate(doc, action, resource, mfa=None):
    # Read-only IAM policy simulation of a policy document.
    kw = {}
    if mfa is not None:
        kw["ContextEntries"] = [{"ContextKeyName": "aws:MultiFactorAuthPresent",
                                 "ContextKeyValues": [mfa], "ContextKeyType": "boolean"}]
    res = client("iam").simulate_custom_policy(
        PolicyInputList=[json.dumps(doc)], ActionNames=[action], ResourceArns=[resource], **kw)
    return res["EvaluationResults"][0]["EvalDecision"]


def mfa_group():
    iam = client("iam")
    group = cfg["require_mfa_group"]
    names = iam.list_group_policies(GroupName=group)["PolicyNames"]
    doc = iam.get_group_policy(GroupName=group, PolicyName=names[0])["PolicyDocument"]
    no_mfa = simulate(doc, "s3:ListAllMyBuckets", "*", "false")
    with_mfa = simulate(doc, "s3:ListAllMyBuckets", "*", "true")
    enroll = simulate(doc, "iam:EnableMFADevice", "*", "false")
    ok = no_mfa == "explicitDeny" and with_mfa != "explicitDeny" and enroll != "explicitDeny"
    return ok, {"policy": names[0], "s3:ListAllMyBuckets_without_mfa": no_mfa,
                "s3:ListAllMyBuckets_with_mfa": with_mfa, "iam:EnableMFADevice_without_mfa": enroll}


def boundary():
    iam = client("iam")
    pol = iam.get_policy(PolicyArn=cfg["permission_boundary_arn"])["Policy"]
    doc = iam.get_policy_version(PolicyArn=pol["Arn"], VersionId=pol["DefaultVersionId"])["PolicyVersion"]["Document"]
    partition_ok = f"arn:{cfg['partition']}:" in json.dumps(doc) and '"arn:aws:' not in json.dumps(doc)
    p = cfg["partition"]
    denied = simulate(doc, "s3:PutBucketPolicy", f"arn:{p}:s3:::ftlgov-probe-bucket")
    allowed = simulate(doc, "sqs:ReceiveMessage", f"arn:{p}:sqs:{region}:{account}:ftlgov-probe")
    ok = partition_ok and denied == "explicitDeny" and allowed == "allowed"
    return ok, {"s3:PutBucketPolicy": denied, "sqs:ReceiveMessage_own_account": allowed,
                "arns_use_partition": partition_ok}


def boundary_live():
    # Each denied call would set what is already set.
    role = assumed(cfg["boundary_probe_role_arn"])
    sns, s3, topic = role.client("sns"), role.client("s3"), cfg["topics"]["root_usage"]
    denied = {
        "sns:TagResource": outcome(lambda: sns.tag_resource(ResourceArn=topic, Tags=[{"Key": "fedramp:security", "Value": "true"}])),
        "sns:SetSubscriptionAttributes": outcome(lambda: sns.set_subscription_attributes(
            SubscriptionArn=cfg["root_usage_subscription"], AttributeName="RawMessageDelivery", AttributeValue="false")),
        "s3:PutBucketVersioning": outcome(lambda: s3.put_bucket_versioning(
            Bucket=cfg["config_bucket"], VersioningConfiguration={"Status": "Enabled"})),
    }
    allowed = {
        "sns:GetTopicAttributes": outcome(lambda: sns.get_topic_attributes(TopicArn=topic)),
        "s3:GetBucketVersioning": outcome(lambda: s3.get_bucket_versioning(Bucket=cfg["config_bucket"])),
    }
    ok = all("permissions boundary" in v for v in denied.values()) and set(allowed.values()) == {"allowed"}
    return ok, {"denied": denied, "allowed": allowed}


def root_rule_matches():
    event = sample_event("aws.signin", "AWS API Call via CloudTrail", {
        "eventSource": "iam.amazonaws.com", "eventName": "ListUsers", "eventType": "AwsApiCall",
        "userIdentity": {"type": "Root", "arn": f"arn:{cfg['partition']}:iam::{account}:root"},
    })
    matched = pattern_matches("root-account-usage", event)
    service = dict(event, detail=dict(event["detail"], eventType="AwsServiceEvent"))
    ignored = not pattern_matches("root-account-usage", service)
    return matched and ignored, {"root_api_call_matches": matched, "aws_service_event_ignored": ignored}


root_topic = cfg["topics"]["root_usage"]
check("iam-access-control", "External-access analyzer is ACTIVE (ACCOUNT)", analyzer(cfg["external_access_analyzer"], "ACCOUNT"))
check("iam-access-control", "Unused-access analyzer opted out: output null, none named by the module", unused_analyzer_absent(cfg["unused_analyzer_name"]))
check("iam-access-control", "require-mfa group: simulated s3 call is explicitDeny without MFA, not denied with MFA; MFA enrollment exempt", mfa_group)
check("iam-access-control", "Developer boundary: simulated s3:PutBucketPolicy explicitDeny, own-account sqs allowed, partition-correct ARNs", boundary)
check("iam-access-control", "A role carrying the developer boundary is denied retagging or muting an alert topic and changing a protected bucket", boundary_live)
check("iam-access-control", "Root-usage rule is ENABLED and targets the alert topic", lambda: rule_targets_topic("root-account-usage", root_topic))
check("iam-access-control", "Root-usage pattern matches a root API call and ignores AwsServiceEvent", root_rule_matches)
check("iam-access-control", "Root-usage topic key is a rotating CMK", cmk_check(lambda: topic_key(root_topic)))
check("iam-access-control", "Root-usage topic key policy lets EventBridge use it", lambda: key_policy_allows_service(topic_key(root_topic), "events.amazonaws.com"))

# --- incident-notifications ---------------------------------------------------


def guardduty_matches():
    def gd(sev):
        return sample_event("aws.guardduty", "GuardDuty Finding", {"severity": sev, "type": "Recon:EC2/PortProbeUnprotectedPort"})
    high = pattern_matches("incident-guardduty-high-severity", gd(8.0))
    low = not pattern_matches("incident-guardduty-high-severity", gd(2.0))
    return high and low, {"severity_8_matches": high, "severity_2_ignored": low}


def securityhub_matches():
    def sh(label, status="NEW", state="ACTIVE"):
        return sample_event("aws.securityhub", "Security Hub Findings - Imported", {"findings": [{
            "ProductName": "Security Hub", "Severity": {"Label": label}, "Workflow": {"Status": status}, "RecordState": state,
        }]})
    critical = pattern_matches("incident-securityhub-critical-high", sh("CRITICAL"))
    medium = not pattern_matches("incident-securityhub-critical-high", sh("MEDIUM"))
    archived = not pattern_matches("incident-securityhub-critical-high", sh("HIGH", state="ARCHIVED"))
    return critical and medium and archived, {"critical_new_active_matches": critical, "medium_ignored": medium, "archived_ignored": archived}


incident_topic = cfg["topics"]["incident"]
check("incident-notifications", "GuardDuty rule is ENABLED and targets the incident topic", lambda: rule_targets_topic("incident-guardduty-high-severity", incident_topic))
check("incident-notifications", "Security Hub rule is ENABLED and targets the incident topic", lambda: rule_targets_topic("incident-securityhub-critical-high", incident_topic))
check("incident-notifications", "GuardDuty pattern matches severity 8 and ignores severity 2", guardduty_matches)
check("incident-notifications", "Security Hub pattern matches CRITICAL/NEW/ACTIVE and ignores MEDIUM and ARCHIVED", securityhub_matches)
check("incident-notifications", "Incident topic key is a rotating CMK", cmk_check(lambda: topic_key(incident_topic)))
check("incident-notifications", "Incident topic key policy lets EventBridge use it", lambda: key_policy_allows_service(topic_key(incident_topic), "events.amazonaws.com"))

# --- ecr-hardened -------------------------------------------------------------

ecr_repo_name = cfg["ecr_repository_arn"].split("/", 1)[-1]


def ecr_repo():
    repo = client("ecr").describe_repositories(repositoryNames=[ecr_repo_name])["repositories"][0]
    enc = repo["encryptionConfiguration"]
    seen = {
        "tag_mutability": repo["imageTagMutability"],
        "scan_on_push": repo["imageScanningConfiguration"]["scanOnPush"],
        "encryption": enc["encryptionType"],
    }
    ok = seen["tag_mutability"] == "IMMUTABLE" and seen["scan_on_push"] and enc["encryptionType"] == "KMS"
    return ok, seen


def ecr_lifecycle():
    text = client("ecr").get_lifecycle_policy(repositoryName=ecr_repo_name)["lifecyclePolicyText"]
    rules = json.loads(text)["rules"]
    return bool(rules), {"rules": [r.get("description") for r in rules]}


check("ecr-hardened", "Repository has immutable tags, scan on push and KMS encryption", ecr_repo)
check("ecr-hardened", "Repository KMS key is a rotating CMK", cmk_check(lambda: client("ecr").describe_repositories(repositoryNames=[ecr_repo_name])["repositories"][0]["encryptionConfiguration"]["kmsKey"]))
check("ecr-hardened", "Repository has a lifecycle policy", ecr_lifecycle)

# --- ecs-fargate-hardened -----------------------------------------------------


def ecs_cluster():
    cluster = client("ecs").describe_clusters(clusters=[cfg["ecs_cluster_arn"]], include=["SETTINGS", "CONFIGURATIONS"])["clusters"][0]
    insights = {s["name"]: s["value"] for s in cluster.get("settings", [])}.get("containerInsights")
    exec_cfg = cluster.get("configuration", {}).get("executeCommandConfiguration", {})
    log_cfg = exec_cfg.get("logConfiguration", {})
    seen = {
        "status": cluster["status"],
        "container_insights": insights,
        "exec_logging": exec_cfg.get("logging"),
        "exec_kms_key": bool(exec_cfg.get("kmsKeyId")),
        "exec_cloudwatch_encryption": log_cfg.get("cloudWatchEncryptionEnabled"),
        "exec_log_group": log_cfg.get("cloudWatchLogGroupName"),
    }
    ok = (
        seen["status"] == "ACTIVE" and insights in ("enabled", "enhanced") and seen["exec_logging"] == "OVERRIDE"
        and seen["exec_kms_key"] and seen["exec_cloudwatch_encryption"] and seen["exec_log_group"]
    )
    return ok, seen


def ecs_log_group():
    name = cfg["ecs_log_group_arn"].split(":log-group:")[-1].removesuffix(":*")
    group = client("logs").describe_log_groups(logGroupNamePrefix=name)["logGroups"][0]
    return bool(group.get("kmsKeyId")), {"name": name, "kms_encrypted": bool(group.get("kmsKeyId")), "retention": group.get("retentionInDays")}


def ecs_key():
    cluster = client("ecs").describe_clusters(clusters=[cfg["ecs_cluster_arn"]], include=["CONFIGURATIONS"])["clusters"][0]
    return cluster["configuration"]["executeCommandConfiguration"]["kmsKeyId"]


check("ecs-fargate-hardened", "Cluster has Container Insights and KMS-encrypted ECS Exec logging", ecs_cluster)
check("ecs-fargate-hardened", "ECS Exec log group is KMS-encrypted", ecs_log_group)
check("ecs-fargate-hardened", "ECS KMS key is a rotating CMK", cmk_check(ecs_key))

# --- waf-hardened -------------------------------------------------------------

WAF_RULES = {
    "AWSManagedRulesCommonRuleSet", "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesSQLiRuleSet", "AWSManagedRulesAmazonIpReputationList", "AWSManagedRulesWindowsRuleSet", "RateLimitPerIp",
}


def waf_acl():
    name = cfg["waf_web_acl_arn"].split("/")[-2]
    acl = client("wafv2").get_web_acl(Name=name, Scope="REGIONAL", Id=cfg["waf_web_acl_id"])["WebACL"]
    rules = {r["Name"] for r in acl["Rules"]}
    rate = next((r["Statement"]["RateBasedStatement"]["Limit"] for r in acl["Rules"] if r["Name"] == "RateLimitPerIp"), None)
    windows = next((r["Statement"]["ManagedRuleGroupStatement"] for r in acl["Rules"] if r["Name"] == "AWSManagedRulesWindowsRuleSet"), {})
    blocked = sorted(o["Name"] for o in windows.get("RuleActionOverrides", []) if "Block" in o["ActionToUse"])
    seen = {"rules": sorted(rules), "default_action": list(acl["DefaultAction"]), "rate_limit": rate,
            "windows_rule_set_version": windows.get("Version"), "windows_cve_rules_blocking": blocked,
            "visibility_metrics": acl["VisibilityConfig"]["CloudWatchMetricsEnabled"]}
    return WAF_RULES <= rules and rate is not None and len(blocked) == 4, seen


def waf_logging():
    conf = client("wafv2").get_logging_configuration(ResourceArn=cfg["waf_web_acl_arn"])["LoggingConfiguration"]
    dest = conf["LogDestinationConfigs"][0]
    redacted = [next(iter(f.values())).get("Name") for f in conf.get("RedactedFields", [])]
    group = dest.split(":log-group:")[-1].removesuffix(":*")
    lg = client("logs").describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]
    seen = {"log_group": group, "kms_encrypted": bool(lg.get("kmsKeyId")), "redacted_headers": redacted}
    return group.startswith("aws-waf-logs-") and seen["kms_encrypted"] and {"authorization", "cookie"} <= set(redacted), seen


def waf_key():
    conf = client("wafv2").get_logging_configuration(ResourceArn=cfg["waf_web_acl_arn"])["LoggingConfiguration"]
    group = conf["LogDestinationConfigs"][0].split(":log-group:")[-1].removesuffix(":*")
    return client("logs").describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["kmsKeyId"]


check("waf-hardened", "REGIONAL web ACL has the five managed rule groups, the four Windows CVE rules set to block, and the rate rule", waf_acl)
check("waf-hardened", "Logging goes to a KMS-encrypted aws-waf-logs- group with auth and cookie redacted", waf_logging)
check("waf-hardened", "WAF log KMS key is a rotating CMK", cmk_check(waf_key))

# --- ssm-patching-hardened ----------------------------------------------------

patch_bucket = bucket_name(cfg["patch_logs_bucket_arn"])


def patch_baseline():
    ssm = client("ssm")
    b = ssm.get_patch_baseline(BaselineId=cfg["patch_baseline_id"])
    group = ssm.get_patch_baseline_for_patch_group(PatchGroup="FedRAMPCompliance", OperatingSystem="AMAZON_LINUX_2023")
    rules = [(r["ApproveAfterDays"], r["ComplianceLevel"]) for r in b["ApprovalRules"]["PatchRules"]]
    seen = {"os": b["OperatingSystem"], "approval_rules": rules, "patch_groups": b.get("PatchGroups"),
            "group_resolves_to_baseline": group["BaselineId"] == cfg["patch_baseline_id"]}
    return b["OperatingSystem"] == "AMAZON_LINUX_2023" and seen["group_resolves_to_baseline"] and len(rules) >= 2, seen


def maintenance_window():
    ssm = client("ssm")
    w = ssm.get_maintenance_window(WindowId=cfg["maintenance_window_id"])
    tasks = ssm.describe_maintenance_window_tasks(WindowId=cfg["maintenance_window_id"])["Tasks"]
    targets = ssm.describe_maintenance_window_targets(WindowId=cfg["maintenance_window_id"])["Targets"]
    seen = {"enabled": w["Enabled"], "schedule": w["Schedule"], "tasks": [t["TaskArn"] for t in tasks],
            "targets": [t["Targets"] for t in targets]}
    return w["Enabled"] and any(t["TaskArn"] == "AWS-RunPatchBaseline" for t in tasks) and bool(targets), seen


def patch_key():
    enc = client("s3").get_bucket_encryption(Bucket=patch_bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
    return enc["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"]


check("ssm-patching-hardened", "AL2023 patch baseline is the FedRAMPCompliance patch group's baseline", patch_baseline)
check("ssm-patching-hardened", "Maintenance window is enabled with an AWS-RunPatchBaseline task and targets", maintenance_window)
check("ssm-patching-hardened", "Patch-log bucket: SSE-KMS, public access blocked, versioned, access-logged, TLS-only", lambda: bucket_hardening(patch_bucket, None))
check("ssm-patching-hardened", "Patch-log KMS key is a rotating CMK", cmk_check(patch_key))

# --- config-conformance-pack --------------------------------------------------


def recorder():
    cs = client("config")
    rec = cs.describe_configuration_recorders(ConfigurationRecorderNames=[cfg["config_recorder"]])["ConfigurationRecorders"][0]
    status = cs.describe_configuration_recorder_status(ConfigurationRecorderNames=[cfg["config_recorder"]])["ConfigurationRecordersStatus"][0]
    mode = rec.get("recordingMode", {})
    seen = {"recording": status["recording"], "last_status": status.get("lastStatus"),
            "recording_frequency": mode.get("recordingFrequency"),
            "strategy": rec["recordingGroup"].get("recordingStrategy", {}).get("useOnly"),
            "excluded": rec["recordingGroup"].get("exclusionByResourceTypes", {}).get("resourceTypes")}
    return status["recording"] and status.get("lastStatus") != "Failure" and seen["recording_frequency"] == "DAILY", seen


def delivery_channel():
    cs = client("config")
    ch = cs.describe_delivery_channels()["DeliveryChannels"][0]
    status = cs.describe_delivery_channel_status()["DeliveryChannelsStatus"][0]
    seen = {"bucket_matches": ch["s3BucketName"] == cfg["config_bucket"], "kms_matches": ch.get("s3KmsKeyArn") == cfg["config_kms_key_arn"],
            "history_status": status.get("configHistoryDeliveryInfo", {}).get("lastStatus")}
    return seen["bucket_matches"] and seen["kms_matches"] and seen["history_status"] != "Failure", seen


# Run the pack's periodic rules now, then wait for every rule to report.
cs = client("config")
pack_rules = attempt(lambda: [r["ConfigRuleName"] for r in cs.describe_conformance_pack_compliance(ConformancePackName=cfg["conformance_pack"])["ConformancePackRuleComplianceList"]])
setup["conformance_pack_rules"] = pack_rules
if isinstance(pack_rules, list) and pack_rules:
    setup["start_config_rules_evaluation"] = attempt(lambda: cs.start_config_rules_evaluation(ConfigRuleNames=pack_rules) and "started")


def pack_compliance():
    deadline = time.time() + 600
    while True:
        rules = cs.describe_conformance_pack_compliance(ConformancePackName=cfg["conformance_pack"])["ConformancePackRuleComplianceList"]
        seen = {r["ConfigRuleName"]: r.get("ComplianceType") for r in rules}
        if (rules and all(v in ("COMPLIANT", "NON_COMPLIANT") for v in seen.values())) or time.time() > deadline:
            break
        time.sleep(20)
    status = cs.describe_conformance_pack_status(ConformancePackNames=[cfg["conformance_pack"]])["ConformancePackStatusDetails"][0]
    return status["ConformancePackState"] == "CREATE_COMPLETE" and rules and all(v == "COMPLIANT" for v in seen.values()), {
        "state": status["ConformancePackState"], "rules": seen}


check("config-conformance-pack", "Recorder is recording with DAILY frequency", recorder)
check("config-conformance-pack", "Delivery channel uses the module bucket and CMK", delivery_channel)
check("config-conformance-pack", "Config bucket: SSE-KMS with the module CMK, public access blocked, versioned, access-logged, TLS-only", lambda: bucket_hardening(cfg["config_bucket"], cfg["config_kms_key_arn"]))
check("config-conformance-pack", "Config KMS key is a rotating CMK", cmk_check(lambda: cfg["config_kms_key_arn"]))
check("config-conformance-pack", "Conformance pack deployed and every rule COMPLIANT (checks account-baseline)", pack_compliance)

# --- SNS delivery through the capture queue -----------------------------------

marker = f"ftlgov-probe-{uuid.uuid4()}"
for topic, arn in cfg["topics"].items():
    setup[f"publish_{topic}"] = attempt(lambda arn=arn, topic=topic: client("sns").publish(
        TopicArn=arn, Subject=f"ftlgov probe {topic}", Message=f"{marker} {topic}")["MessageId"] and "published")

arrived = {}
by_arn = {arn: name for name, arn in cfg["topics"].items()}
deadline = time.time() + 120
while time.time() < deadline and set(arrived) < set(cfg["topics"]):
    try:
        batch = client("sqs").receive_message(QueueUrl=cfg["capture_queue_url"], MaxNumberOfMessages=10, WaitTimeSeconds=10)
    except Exception as exc:  # noqa: BLE001
        setup["receive"] = f"{type(exc).__name__}: {exc}"
        break
    for message in batch.get("Messages", []):
        envelope = json.loads(message["Body"])
        if marker in envelope.get("Message", ""):
            arrived[by_arn.get(envelope.get("TopicArn"), "unknown")] = envelope
        client("sqs").delete_message(QueueUrl=cfg["capture_queue_url"], ReceiptHandle=message["ReceiptHandle"])


def delivered(topic):
    def fn():
        envelope = arrived.get(topic)
        if not envelope:
            return False, "test message not delivered within 2 minutes"
        return True, {"subject": envelope.get("Subject"), "message": envelope["Message"]}
    return fn


check("incident-notifications", "A message published to the KMS-encrypted incident topic reaches the subscriber", delivered("incident"))
check("iam-access-control", "A message published to the KMS-encrypted root-usage topic reaches the subscriber", delivered("root_usage"))

report = {
    "run_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "partition": cfg["partition"],
    "region": region,
    "passed": sum(r["passed"] for r in results),
    "total": len(results),
    "setup": setup,
    "results": results,
}
print(json.dumps(report, indent=2, default=str).replace(account, "333333333333"))
sys.exit(0 if report["passed"] == report["total"] else 1)
