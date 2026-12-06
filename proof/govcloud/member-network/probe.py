"""Probe the GovCloud network proof stack and write the results as JSON.

Usage:
    terraform output -json probe > probe-inputs.json
    python probe.py probe-inputs.json [--dev-profile PROFILE] > govcloud-member-network-run.json

The profile defaults to govcloud-dev-admin (or PROBE_DEV_PROFILE). Every
client uses FIPS endpoints.

Read-back checks ask AWS what was created: endpoint state, private DNS and
DNS entries, flow-log delivery and log-group keys, the DNS Firewall
association, the EKS endpoint and encryption config, and the RDS instance
and parameter group. Behavior checks: the private EKS API hostname must
resolve only to private addresses from the public internet; the
ftlgov-net-probe Lambda (in an app subnet) must reach the database on 5432
with TLS 1.2+, be refused on a plain startup and be blocked on 22; and the
flow log group must then hold ACCEPT and REJECT records for that traffic
(polled for up to 12 minutes). These modules own no SNS topics, so
there is no capture queue. One failed check never stops the others. The
account ID in the output is replaced with a placeholder.
"""

import argparse
import ipaddress
import json
import os
import pathlib
import socket
import sys
import time
import urllib.parse

os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"  # before any client is built

import boto3  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("inputs")
parser.add_argument("--dev-profile", default=os.environ.get("PROBE_DEV_PROFILE", "govcloud-dev-admin"))
args = parser.parse_args()

cfg = json.loads(pathlib.Path(args.inputs).read_text(encoding="utf-8-sig"))
region = cfg["region"]
session = boto3.Session(profile_name=args.dev_profile, region_name=region)
results = []


def client(name):
    return session.client(name)


def check(module, name, fn):
    """fn returns (passed, observed). An exception is a failed check."""
    try:
        passed, observed = fn()
    except Exception as exc:  # noqa: BLE001 - the error text is the evidence
        passed, observed = False, f"{type(exc).__name__}: {exc}"
    results.append({"module": module, "check": name, "passed": bool(passed), "observed": observed})


def rotating_cmk(key_id):
    kms = client("kms")
    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
    rotation = kms.get_key_rotation_status(KeyId=meta["KeyId"])["KeyRotationEnabled"]
    ok = meta["KeyManager"] == "CUSTOMER" and rotation and meta["KeyState"] == "Enabled"
    return ok, {"key_manager": meta["KeyManager"], "rotation": rotation, "state": meta["KeyState"]}


def log_group(name):
    groups = client("logs").describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    return next(g for g in groups if g["logGroupName"] == name)


def log_group_cmk(name):
    group = log_group(name)
    key = group.get("kmsKeyId")
    if not key:
        return False, {"log_group": name, "kmsKeyId": None}
    ok, key_info = rotating_cmk(key)
    return ok, {"log_group": name, "retention_days": group.get("retentionInDays"), **key_info}


# --- network-perimeter-vpc ------------------------------------------------------

ec2 = client("ec2")
vpc_filter = [{"Name": "vpc-id", "Values": [cfg["vpc_id"]]}]


def no_internet_path():
    igws = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [cfg["vpc_id"]]}])["InternetGateways"]
    nats = [n for n in ec2.describe_nat_gateways(Filter=vpc_filter)["NatGateways"] if n["State"] != "deleted"]
    routes = []
    for table in ec2.describe_route_tables(Filters=vpc_filter)["RouteTables"]:
        for r in table["Routes"]:
            if r.get("DestinationCidrBlock") == "0.0.0.0/0":
                routes.append({"table": table["RouteTableId"], "target": r.get("GatewayId") or r.get("NatGatewayId")})
    return not igws and not nats and not routes, {"igws": len(igws), "nat_gateways": len(nats), "default_routes": routes}


def flow_logs_active():
    logs = ec2.describe_flow_logs(Filters=[{"Name": "resource-id", "Values": [cfg["vpc_id"]]}])["FlowLogs"]
    view = [{k: f.get(k) for k in ("FlowLogStatus", "DeliverLogsStatus", "TrafficType", "LogGroupName")} for f in logs]
    ok = any(
        f["FlowLogStatus"] == "ACTIVE" and f.get("DeliverLogsStatus") == "SUCCESS" and f.get("TrafficType") == "ALL" and f.get("LogGroupName") == cfg["flow_log_group"]
        for f in logs
    )
    return ok, view


def invoke_net_probe():
    lam = client("lambda")
    lam.get_waiter("function_active_v2").wait(FunctionName=cfg["net_probe_function"])
    resp = lam.invoke(FunctionName=cfg["net_probe_function"])
    body = json.loads(resp["Payload"].read())
    if resp.get("FunctionError"):
        raise RuntimeError(f"{resp['FunctionError']}: {body}")
    return body


probe_started_ms = int(time.time() * 1000)
try:
    net = invoke_net_probe()
except Exception as exc:  # noqa: BLE001 - every check below reports it
    net = {"invoke_error": f"{type(exc).__name__}: {exc}"}


def net_step(name):
    step = net.get(name)
    if step is None:
        raise RuntimeError(net.get("invoke_error", f"no {name} result"))
    return step


def net_tls():
    tcp, tls = net_step("tcp_5432"), net_step("tls")
    ok = tcp.get("connected") and tls.get("ssl_reply") == "S" and tls.get("version") in ("TLSv1.2", "TLSv1.3")
    return ok, {"tcp_5432": tcp, "tls": tls}


def net_plain_refused():
    r = net_step("plain_startup")
    text = (r.get("message") or "").lower()
    # rds.force_ssl refuses a plain startup with pg_hba "... no encryption".
    return r.get("message_type") == "E" and "no encryption" in text, r


def net_ssh_blocked():
    r = net_step("tcp_22")
    # A timeout means the packets were dropped (NACL); a refusal would mean something answered.
    return r.get("connected") is False and "timed out" in (r.get("error") or "").lower(), r


def probe_enis():
    lam = ec2.describe_network_interfaces(Filters=vpc_filter + [{"Name": "group-id", "Values": [cfg["net_probe_sg_id"]]}])["NetworkInterfaces"]
    db_enis = ec2.describe_network_interfaces(Filters=vpc_filter + [{"Name": "description", "Values": ["RDSNetworkInterface"]}])["NetworkInterfaces"]
    return {e["NetworkInterfaceId"] for e in lam + db_enis}, {e["PrivateIpAddress"] for e in lam}


def flow_records():
    # Wait for the probe Lambda's traffic: an ACCEPT on 5432 and a REJECT on 22, from its ENI or the DB ENIs.
    enis, probe_ips = probe_enis()
    db_ip = (net.get("tcp_5432") or {}).get("peer")
    logs = client("logs").get_paginator("filter_log_events")
    start = probe_started_ms - 5 * 60 * 1000  # a record's timestamp is its aggregation window start
    deadline = time.time() + 12 * 60
    found = {}
    while True:
        for page in logs.paginate(logGroupName=cfg["flow_log_group"], filterPattern="?ACCEPT ?REJECT", startTime=start):
            for e in page["events"]:
                f = e["message"].split()
                # Default format: version account eni src dst srcport dstport proto packets bytes start end action status
                # Only TCP between the probe Lambda and the database, from this run.
                if len(f) < 14 or f[2] not in enis or f[7] != "6" or int(f[10]) * 1000 < start:
                    continue
                if f[3] not in probe_ips or f[4] != db_ip:
                    continue
                if f[12] == "ACCEPT" and f[6] == "5432":
                    found.setdefault("ACCEPT", e["message"])
                if f[12] == "REJECT" and f[6] == "22":
                    found.setdefault("REJECT", e["message"])
        if len(found) == 2 or time.time() > deadline:
            break
        time.sleep(30)
    redact = {k: " ".join(v.split()[2:]) for k, v in found.items()}  # drop version and account
    return len(found) == 2, {"enis": sorted(enis), "probe_ips": sorted(probe_ips), "db_ip": db_ip, "records": redact}


def database_nacl():
    acls = ec2.describe_network_acls(Filters=vpc_filter + [{"Name": "association.subnet-id", "Values": cfg["database_subnet_ids"]}])["NetworkAcls"]
    custom = [a for a in acls if not a["IsDefault"]]
    covered = {x["SubnetId"] for a in custom for x in a["Associations"]}
    entries = [
        (e["Egress"], e["RuleAction"], e["Protocol"], e.get("CidrBlock"), e.get("PortRange", {}).get("From"), e.get("PortRange", {}).get("To"))
        for a in custom for e in a["Entries"] if e["RuleNumber"] < 32767
    ]
    port, apps = cfg["database_port"], cfg["app_subnet_cidrs"]
    # Only allow rules: app CIDRs in on the DB port, app CIDRs out on ephemeral ports; the implicit * rule denies the rest.
    want = sorted([(False, "allow", "6", c, port, port) for c in apps] + [(True, "allow", "6", c, 1024, 65535) for c in apps])
    ok = covered == set(cfg["database_subnet_ids"]) and sorted(entries) == want
    return ok, {"acls": [a["NetworkAclId"] for a in custom], "entries": entries, "expected": want}


def dns_firewall():
    r53 = client("route53resolver")
    assoc = r53.list_firewall_rule_group_associations(VpcId=cfg["vpc_id"])["FirewallRuleGroupAssociations"]
    mine = [a for a in assoc if a["FirewallRuleGroupId"] == cfg["dns_firewall_rule_group"]]
    rules = r53.list_firewall_rules(FirewallRuleGroupId=cfg["dns_firewall_rule_group"])["FirewallRules"]
    ok = any(a["Status"] == "COMPLETE" for a in mine) and any(r["Action"] == "BLOCK" for r in rules)
    return ok, {
        "associations": [{k: a.get(k) for k in ("Status", "MutationProtection", "Priority")} for a in mine],
        "rules": [{k: r.get(k) for k in ("Name", "Action", "BlockResponse")} for r in rules],
    }


check("network-perimeter-vpc", "no internet gateway, NAT or default route", no_internet_path)
check("network-perimeter-vpc", "flow log ACTIVE, delivering ALL traffic to the module log group", flow_logs_active)
check("network-perimeter-vpc", "flow log group encrypted with a rotating CMK", lambda: log_group_cmk(cfg["flow_log_group"]))
check("network-perimeter-vpc", "From the app subnet, TCP 5432 reaches the database and TLS is negotiated", net_tls)
check("network-perimeter-vpc", "A plain (non-TLS) startup is refused by the server (rds.force_ssl)", net_plain_refused)
check("network-perimeter-vpc", "TCP 22 to the database is blocked", net_ssh_blocked)
check("network-perimeter-vpc", "flow log ACCEPT/REJECT traffic records delivered", flow_records)
check("network-perimeter-vpc", "database NACL allows only app CIDRs on the DB port plus return traffic", database_nacl)
check("network-perimeter-vpc", "DNS Firewall rule group associated and blocking", dns_firewall)


# --- fips-vpc-endpoints ---------------------------------------------------------

def endpoints():
    return {e["VpcEndpointId"]: e for e in ec2.describe_vpc_endpoints(Filters=vpc_filter)["VpcEndpoints"]}


def interface_endpoints(ids):
    def fn():
        found = endpoints()
        view, ok = {}, True
        for name, eid in ids.items():
            e = found.get(eid)
            if not e:
                view[name], ok = "missing", False
                continue
            dns = [d["DnsName"] for d in e.get("DnsEntries", [])]
            # The service's primary private DNS name (read back from AWS) must be in DnsEntries; the vpce-* names always are.
            # Only the primary: secondary names (e.g. *.api.aws dual-stack) depend on the endpoint's IP type.
            private = ec2.describe_vpc_endpoint_services(ServiceNames=[e["ServiceName"]])["ServiceDetails"][0].get("PrivateDnsName")
            fips_dns = bool(private) and private in dns and ("-fips" not in name or "-fips" in private)
            good = (
                e["State"] == "available"
                and e["PrivateDnsEnabled"]
                and e["ServiceName"] == f"com.amazonaws.{region}.{name}"
                and sorted(e["SubnetIds"]) == sorted(cfg["endpoint_subnet_ids"])
                and [g["GroupId"] for g in e["Groups"]] == [cfg["endpoint_sg_id"]]
                and fips_dns
            )
            ok &= good
            view[name] = {"state": e["State"], "service": e["ServiceName"], "private_dns": e["PrivateDnsEnabled"], "private_dns_name": private, "dns_entries": [d for d in dns if not d.startswith("vpce-")], "ok": good}
        return ok and bool(ids), view

    return fn


def s3_gateway():
    gw = [e for e in endpoints().values() if e["VpcEndpointType"] == "Gateway"]
    view = [{"service": e["ServiceName"], "state": e["State"], "route_tables": len(e["RouteTableIds"])} for e in gw]
    return any(e["ServiceName"] == f"com.amazonaws.{region}.s3" and e["State"] == "available" for e in gw), view


def endpoint_sg():
    sg = ec2.describe_security_groups(GroupIds=[cfg["endpoint_sg_id"]])["SecurityGroups"][0]
    ingress = [{"ports": (p.get("FromPort"), p.get("ToPort")), "cidrs": [r["CidrIp"] for r in p.get("IpRanges", [])]} for p in sg["IpPermissions"]]
    ok = (
        not sg["IpPermissionsEgress"]
        and bool(ingress)
        and all(p.get("IpProtocol") == "tcp" and not p.get("Ipv6Ranges") and not p.get("UserIdGroupPairs") and not p.get("PrefixListIds") for p in sg["IpPermissions"])
        and all(i["ports"] == (443, 443) and i["cidrs"] == [cfg["vpc_cidr"]] for i in ingress)
    )
    return ok, {"ingress": ingress, "egress_rules": len(sg["IpPermissionsEgress"])}


check("fips-vpc-endpoints", "-fips interface endpoints available, -fips private DNS name present in DnsEntries", interface_endpoints(cfg["fips_endpoint_ids"]))
check("fips-vpc-endpoints", "standard interface endpoints available, private DNS name present in DnsEntries", interface_endpoints(cfg["standard_endpoint_ids"]))
check("fips-vpc-endpoints", "S3 gateway endpoint available", s3_gateway)
check("fips-vpc-endpoints", "endpoint security group: tcp 443 from the VPC CIDR only, no egress", endpoint_sg)


# --- eks-hardened ---------------------------------------------------------------

eks = client("eks")


def cluster():
    return eks.describe_cluster(name=cfg["eks_cluster_name"])["cluster"]


def eks_private():
    c = cluster()
    vpc = c["resourcesVpcConfig"]
    ok = c["status"] == "ACTIVE" and vpc["endpointPrivateAccess"] and not vpc["endpointPublicAccess"]
    return ok, {"status": c["status"], "private": vpc["endpointPrivateAccess"], "public": vpc["endpointPublicAccess"], "public_cidrs": vpc.get("publicAccessCidrs")}


def eks_resolves_private():
    # A private-only endpoint's public DNS name returns only the VPC ENI addresses.
    host = urllib.parse.urlparse(cluster()["endpoint"]).hostname
    addrs = sorted({a[4][0] for a in socket.getaddrinfo(host, 443)})
    return bool(addrs) and all(ipaddress.ip_address(a).is_private for a in addrs), {"host_suffix": host.split(".", 1)[1], "addresses": addrs}


def eks_secrets_kms():
    enc = cluster().get("encryptionConfig", [])
    secrets = [e for e in enc if "secrets" in e["resources"]]
    if not secrets:
        return False, {"encryptionConfig": enc}
    ok, info = rotating_cmk(secrets[0]["provider"]["keyArn"])
    return ok, {"resources": secrets[0]["resources"], **info}


def eks_logging():
    enabled = sorted(t for s in cluster()["logging"]["clusterLogging"] if s["enabled"] for t in s["types"])
    want = sorted(["api", "audit", "authenticator", "controllerManager", "scheduler"])
    return enabled == want, enabled


def eks_access():
    c = cluster()
    return c["accessConfig"]["authenticationMode"] == "API" and c.get("upgradePolicy", {}).get("supportType") == "STANDARD", {
        "access": c["accessConfig"],
        "upgrade_policy": c.get("upgradePolicy"),
        "version": c["version"],
    }


check("eks-hardened", "API endpoint private only", eks_private)
check("eks-hardened", "API hostname resolves only to private addresses", eks_resolves_private)
check("eks-hardened", "secrets envelope-encrypted with a rotating CMK", eks_secrets_kms)
check("eks-hardened", "all 5 control-plane log types on", eks_logging)
check("eks-hardened", "control-plane log group encrypted with a rotating CMK", lambda: log_group_cmk(cfg["eks_log_group"]))
check("eks-hardened", "access entries (API mode) and STANDARD support", eks_access)


# --- rds-postgres-hardened ------------------------------------------------------

rds = client("rds")


def db():
    return rds.describe_db_instances(DBInstanceIdentifier=cfg["rds_identifier"])["DBInstances"][0]


def rds_encrypted():
    d = db()
    if not d["StorageEncrypted"]:
        return False, {"StorageEncrypted": False}
    ok, info = rotating_cmk(d["KmsKeyId"])
    return ok, {"storage_encrypted": True, **info}


def rds_settings():
    d = db()
    view = {k: d.get(k) for k in (
        "DBInstanceStatus", "DBInstanceClass", "EngineVersion", "MultiAZ", "PubliclyAccessible", "DeletionProtection",
        "IAMDatabaseAuthenticationEnabled", "PerformanceInsightsEnabled", "PerformanceInsightsRetentionPeriod",
        "EnabledCloudwatchLogsExports", "MonitoringInterval", "AutoMinorVersionUpgrade", "CopyTagsToSnapshot",
    )}
    ok = (
        d["DBInstanceStatus"] == "available"
        and d["MultiAZ"]
        and not d["PubliclyAccessible"]
        and d["DeletionProtection"]
        and d["IAMDatabaseAuthenticationEnabled"]
        and d.get("PerformanceInsightsEnabled")
        and sorted(d.get("EnabledCloudwatchLogsExports", [])) == ["postgresql", "upgrade"]
    )
    return ok, view


def rds_pi_kms():
    d = db()
    return d.get("PerformanceInsightsKMSKeyId") == d["KmsKeyId"], {"pi_key_matches_storage_key": d.get("PerformanceInsightsKMSKeyId") == d["KmsKeyId"]}


def rds_params():
    want = {"rds.force_ssl": "1", "log_connections": "1", "log_disconnections": "1", "log_statement": "ddl"}
    got = {}
    # Effective values from any Source: rds.force_ssl=1 is the PG16 default, so it shows as Source=system.
    for page in rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=cfg["rds_parameter_group"]):
        for p in page["Parameters"]:
            if p["ParameterName"] in want:
                got[p["ParameterName"]] = {"value": p.get("ParameterValue"), "source": p.get("Source")}
    in_sync = [g["ParameterApplyStatus"] for g in db()["DBParameterGroups"] if g["DBParameterGroupName"] == cfg["rds_parameter_group"]]
    logging_user_set = all(got.get(k, {}).get("source") == "user" for k in want if k != "rds.force_ssl")
    ok = all(got.get(k, {}).get("value") == v for k, v in want.items()) and logging_user_set and in_sync == ["in-sync"]
    return ok, {"params": got, "apply_status": in_sync}


def rds_secret():
    s = client("secretsmanager").describe_secret(SecretId=cfg["rds_secret_arn"])
    if not s.get("KmsKeyId"):
        return False, {"KmsKeyId": None}
    ok, info = rotating_cmk(s["KmsKeyId"])
    return ok and s.get("OwningService") == "rds", {"owning_service": s.get("OwningService"), "rotation_enabled": s.get("RotationEnabled"), **info}


def rds_subnets():
    group = db()["DBSubnetGroup"]
    ids = sorted(s["SubnetIdentifier"] for s in group["Subnets"])
    return ids == sorted(cfg["database_subnet_ids"]) and group["VpcId"] == cfg["vpc_id"], {"subnets": len(ids), "in_proof_vpc": group["VpcId"] == cfg["vpc_id"]}


check("rds-postgres-hardened", "storage encrypted with a rotating CMK", rds_encrypted)
check("rds-postgres-hardened", "Multi-AZ, private, deletion protection, IAM auth, Performance Insights, log exports", rds_settings)
check("rds-postgres-hardened", "Performance Insights uses the module CMK", rds_pi_kms)
check("rds-postgres-hardened", "parameter group forces SSL and logs connections, in sync", rds_params)
check("rds-postgres-hardened", "managed master secret encrypted with the module CMK", rds_secret)
check("rds-postgres-hardened", "instance in the proof VPC's database subnets", rds_subnets)
for name in cfg["rds_log_groups"]:
    check("rds-postgres-hardened", f"log group {name.rsplit('/', 1)[1]} encrypted with a rotating CMK", lambda n=name: log_group_cmk(n))


# --- Output ---------------------------------------------------------------------

out = json.dumps(
    {
        "stack": "proof/govcloud/member-network",
        "region": region,
        "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "passed": sum(r["passed"] for r in results),
        "failed": sum(not r["passed"] for r in results),
        "results": results,
    },
    indent=2,
    default=str,
)
print(out.replace(cfg["dev_account_id"], "<dev-account>"))
sys.exit(0 if all(r["passed"] for r in results) else 1)
