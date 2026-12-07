"""
Grades the TLS that was actually negotiated in live traffic and imports
the weak or legacy connections into Security Hub as ASFF findings.
Detective only - it never changes a listener, policy or client.

NSA CSA PP-26-4956 action 6: for systems that can't move to post-quantum
yet, "deploy live traffic detection tuned to identify weak, legacy
cryptography still in use", and use the results to drive and verify
remediation. Static checks of listener policies say what a client *may*
negotiate; these logs say what it *did*.

Sources (only the ones that record the key exchange group are read, since
the group is what separates post-quantum from classical):

1. CloudTrail `tlsDetails` (always): calls made to AWS APIs by your own
   SDKs, tools and services. Logs Insights over the CloudTrail log group.
2. ALB connection logs and NLB TLS access logs (opt-in, ELB_LOG_BUCKET):
   connections from clients to your load balancers. Read from S3.

Grades (the key exchange group decides when the log records it):
  PASS  hybrid or pure ML-KEM key exchange. Not imported.
  WARN  CNSA 1.0 classical: TLS 1.3, or TLS 1.2 ECDHE over P-384/P-521
        with an AEAD suite, or a key exchange the log did not record.
  FAIL  TLS below 1.2, P-256/X25519 or weaker groups, finite-field DHE,
        RSA key exchange, CBC or SHA-1 suites.

Each (source, client or load balancer, version, cipher, group) is one
finding with a stable Id, so a daily run updates it instead of adding a
new one. A query or import that fails, or a result too large to be
complete, fails the invocation: a detective control that swallows the
error reports a false "nothing found".

Env vars:
  CLOUDTRAIL_LOG_GROUP_NAME - log group receiving CloudTrail events
  QUERY_WINDOW_HOURS        - how far back each run looks (default 25)
  ELB_LOG_BUCKET            - bucket holding ALB connection / NLB access
                              logs; empty skips the ELB source
  ELB_LOG_PREFIXES          - JSON list of prefixes in front of AWSLogs/
  MAX_ELB_LOG_OBJECTS       - fail rather than read more objects than this
"""

import gzip
import hashlib
import json
import logging
import os
import re
import time
from datetime import UTC, datetime, timedelta

import boto3

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))

logs = boto3.client("logs")
s3 = boto3.client("s3")
securityhub = boto3.client("securityhub")

LOG_GROUP_NAME = os.environ.get("CLOUDTRAIL_LOG_GROUP_NAME")
WINDOW_HOURS = int(os.environ.get("QUERY_WINDOW_HOURS", "25"))
ELB_LOG_BUCKET = os.environ.get("ELB_LOG_BUCKET", "")
ELB_LOG_PREFIXES = json.loads(os.environ.get("ELB_LOG_PREFIXES", '[""]'))
MAX_ELB_LOG_OBJECTS = int(os.environ.get("MAX_ELB_LOG_OBJECTS", "5000"))
MAX_ROWS = 10_000  # the most rows a Logs Insights query returns
BATCH = 100  # BatchImportFindings takes at most 100 findings per call
SAMPLE_CLIENTS = 5

# Hybrid PQ groups carry "MLKEM" (X25519MLKEM768, SecP256r1MLKEM768,
# SecP384r1MLKEM1024); excluded in the query to keep the result small and
# graded again below. Fields are coalesced so a record without a
# keyExchange (older services) still lands in a group.
CLOUDTRAIL_QUERY = (
    'fields coalesce(tlsDetails.keyExchange, "-") as kex,'
    ' coalesce(tlsDetails.cipherSuite, "-") as cipher,'
    # The role, not each session of it: session names differ per instance
    # and would multiply rows and findings.
    ' coalesce(userIdentity.sessionContext.sessionIssuer.arn, userIdentity.arn, "-") as principal'
    " | filter ispresent(tlsDetails.tlsVersion) and kex not like /MLKEM/"
    " | stats count(*) as calls, min(@timestamp) as first_seen, max(@timestamp) as last_seen,"
    " latest(userAgent) as agent, latest(eventSource) as service, latest(userIdentity.arn) as session"
    " by principal, tlsDetails.tlsVersion, cipher, kex"
)

# Names are compared lower-case. Aliases cover OpenSSL and IANA spellings.
WEAK_GROUPS = {"x25519", "secp256r1", "prime256v1", "p-256", "p256", "secp224r1", "secp192r1", "x448", "ffdhe2048"}
CNSA1_GROUPS = {"secp384r1", "p-384", "p384", "secp521r1", "p-521", "p521", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"}
OLD_VERSIONS = {"sslv2", "sslv3", "tlsv1", "tlsv10", "tlsv11"}
# OpenSSL names with no key exchange prefix (AES128-GCM-SHA256, DES-CBC3-SHA)
# and IANA TLS_RSA_* mean static RSA key exchange.
RSA_KEX = re.compile(r"^(TLS_RSA_|AES|DES|RC4|CAMELLIA|SEED|IDEA|NULL)")
FFDHE = re.compile(r"^(DHE-|EDH-|TLS_DHE_)")
# ALB connection log: timestamp client_ip client_port listener_port
# tls_protocol tls_cipher latency subject validity serial status trace_id
# [tls_keyexchange elb ip_address ...]. The subject is "-" or a quoted
# string with backslash escapes; the status and trace ID anchor the rest,
# so a crafted subject cannot shift tls_keyexchange.
ALB_LINE = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+) (?P<client>\S+) \S+ \S+ (?P<version>\S+) (?P<cipher>\S+) \S+ "
    r'(?:"(?:[^"\\]|\\.)*"|[^"\s]\S*) \S+ \S+ (?:Success|Failed:\S+|-) TID_\S+'
    r"(?: (?P<kex>\S+))?(?: (?P<elb>(?:app|net|gwy)/\S+))?(?: |$)"
)
# Log object names carry the load balancer ID with "/" turned into ".":
# conn_log_<account>_elasticloadbalancing_<region>_app.<name>.<id>_<end>_<ip>_<rand>.log.gz
# Names allow only letters, digits and hyphens, so "." and "_" delimit them.
ELB_KEY = re.compile(r"_elasticloadbalancing_[^_]+_((?:app|net)\.[^._]+\.[^._]+)_")
QUERY_MARGIN_SECONDS = 120  # left after the query for the ELB logs and the import


def _absent(value):
    return value in (None, "", "-")


def _version(value):
    return "" if _absent(value) else re.sub(r"[^a-z0-9]", "", value.lower())


def grade(tls_version, cipher, key_exchange):
    """(grade, reasons) for one negotiated connection, or None when no TLS
    session was established (plain HTTP or a failed handshake)."""
    version = _version(tls_version)
    if not version:
        return None
    suite = "" if _absent(cipher) else cipher.upper()
    group = "" if _absent(key_exchange) else key_exchange.lower()
    fail, warn = [], []

    if version in OLD_VERSIONS:
        fail.append(f"{tls_version} is below TLS 1.2")
    if version != "tlsv13" and suite:
        if RSA_KEX.match(suite):
            fail.append(f"{cipher} uses RSA key exchange (no forward secrecy)")
        elif FFDHE.match(suite) and group not in CNSA1_GROUPS:
            fail.append(f"{cipher} uses finite-field DHE with no 3072-bit or larger group recorded")
        if not any(mode in suite for mode in ("GCM", "CHACHA", "CCM")):
            fail.append(f"{cipher} is a CBC or SHA-1 suite")

    if "mlkem" in group:
        if not fail:
            # CNSA 2.0 needs pure ML-KEM-1024; the ALB CNSA2 policies use no hybrid groups.
            pure_1024 = re.sub(r"[^a-z0-9]", "", group) == "mlkem1024"
            note = "" if pure_1024 else " (commercial PQ, not CNSA 2.0, which needs pure ML-KEM-1024)"
            return "PASS", [f"{key_exchange} is post-quantum key exchange{note}"]
    elif group in WEAK_GROUPS:
        fail.append(f"{key_exchange} key exchange is P-256 strength or weaker")
    elif group in CNSA1_GROUPS:
        warn.append(f"{key_exchange} is CNSA 1.0 classical key exchange, not post-quantum")
    elif group:
        warn.append(f"key exchange {key_exchange} is not recognized; check it by hand")
    else:
        warn.append("the log did not record the key exchange group, so post-quantum use is unverified")

    if suite and not fail and not ("AES_256" in suite or "AES256" in suite):
        warn.append(f"{cipher} is not a CNSA 1.0 suite (AES-256 with SHA-384)")
    if fail:
        return "FAIL", fail
    return "WARN", warn


# --- CloudTrail -------------------------------------------------------------


def _run_query(query, start, end, deadline):
    """Rows of a finished query as dicts. A query that ends any way but
    Complete, or is still running at deadline (epoch seconds), raises: an
    unread log must not look like a quiet one."""
    query_id = logs.start_query(
        logGroupName=LOG_GROUP_NAME, startTime=start, endTime=end, queryString=query, limit=MAX_ROWS
    )["queryId"]
    while True:
        response = logs.get_query_results(queryId=query_id)
        status = response["status"]
        if status == "Complete":
            return [{field["field"]: field["value"] for field in row} for row in response["results"]]
        if status not in ("Scheduled", "Running"):
            raise RuntimeError(f"Logs Insights query {query_id} ended with status {status}")
        if time.time() >= deadline:
            logs.stop_query(queryId=query_id)
            raise RuntimeError(f"Logs Insights query {query_id} was still {status} near the Lambda timeout; stopped it")
        time.sleep(1)


def _utc(value):
    """A stats min/max of @timestamp as ISO 8601. Logs Insights may return
    epoch milliseconds or an already formatted time."""
    try:
        return datetime.fromtimestamp(float(value) / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError, OverflowError, OSError):
        try:
            return datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        except (TypeError, ValueError):
            return value


def cloudtrail_observations(start, end, deadline):
    rows = _run_query(CLOUDTRAIL_QUERY, start, end, deadline)
    if len(rows) >= MAX_ROWS:
        raise RuntimeError(
            f"The CloudTrail query returned {len(rows)} rows, the Logs Insights maximum, so it may be "
            "incomplete. Shorten query_window_hours."
        )
    return [
        {
            "source": "cloudtrail",
            "subject": row.get("principal", "-"),
            "version": row.get("tlsDetails.tlsVersion"),
            "cipher": row.get("cipher"),
            "kex": row.get("kex"),
            "count": int(row.get("calls", 0)),
            "first_seen": _utc(row.get("first_seen")),
            "last_seen": _utc(row.get("last_seen")),
            "detail": f"Last session: {row.get('session', '-')}; last user agent: {row.get('agent', '-')}; last service: {row.get('service', '-')}",
        }
        for row in rows
    ]


# --- ELB logs ---------------------------------------------------------------


def parse_elb_line(line):
    """(load balancer id, client ip, time, version, cipher, kex) from an
    ALB connection log or NLB access log line, or None for a line that
    does not parse. Only field 8 of an ALB line (the client certificate
    subject, which the client controls) may be quoted or hold spaces."""
    if line.startswith("tls "):
        # NLB v3: type version time elb listener client dest conn_time hs_time
        # received sent alert cert_arn cert_serial cipher protocol keyexchange ...
        fields = line.split(" ", 17)
        if len(fields) < 16:
            return None
        kex = fields[16] if len(fields) > 16 else "-"
        return fields[3], fields[5].rsplit(":", 1)[0], fields[2], fields[15], fields[14], kex
    # shortcut: ALB's escaping of quotes inside the subject is undocumented,
    # so a line with a quote inside it is not trusted and counts as unparsed.
    match = ALB_LINE.match(line) if line.count('"') <= 2 else None
    if not match:
        return None
    seen, client, version, cipher, kex, elb = match.group("time", "client", "version", "cipher", "kex", "elb")
    return elb or "-", client, seen, version, cipher, kex or "-"


def _elb_keys(account, region, start, end):
    """Log objects delivered in the window, from the date folders it spans.
    ALB connection logs are conn_log_*; NLB access logs are *_net.*."""
    keys = []
    day = start.date()
    while day <= end.date():
        for root in ELB_LOG_PREFIXES:
            root = f"{root.strip('/')}/" if root.strip("/") else ""  # same as elb_log_roots in main.tf
            prefix = f"{root}AWSLogs/{account}/elasticloadbalancing/{region}/{day:%Y/%m/%d}/"
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=ELB_LOG_BUCKET, Prefix=prefix):
                for obj in page.get("Contents", []):
                    name = obj["Key"].rsplit("/", 1)[-1]
                    if obj["LastModified"] >= start and (name.startswith("conn_log_") or "_net." in name):
                        keys.append(obj["Key"])
        day += timedelta(days=1)
    return keys


def elb_observations(account, region, start, end):
    keys = _elb_keys(account, region, start, end)
    # shortcut: reads each object in this Lambda, bounded by MAX_ELB_LOG_OBJECTS.
    # Upgrade to Athena over the same prefixes for load balancers that log GBs a day.
    if len(keys) > MAX_ELB_LOG_OBJECTS:
        raise RuntimeError(
            f"{len(keys)} ELB log objects in the window, over max_elb_log_objects ({MAX_ELB_LOG_OBJECTS}). "
            "Shorten query_window_hours or raise the limit."
        )
    groups, unparsed = {}, 0
    for key in keys:
        body = s3.get_object(Bucket=ELB_LOG_BUCKET, Key=key)["Body"].read()
        text = gzip.decompress(body).decode("utf-8", "replace") if key.endswith(".gz") else body.decode("utf-8", "replace")
        name = key.rsplit("/", 1)[-1]
        source = "alb-connection-log" if name.startswith("conn_log_") else "nlb-access-log"
        # Older ALB connection log lines have no elb field; the object name does.
        key_elb = ELB_KEY.search(name)
        key_elb = key_elb.group(1).replace(".", "/") if key_elb else "-"
        for line in text.splitlines():
            line = line.strip()
            parsed = parse_elb_line(line) if line else None
            if not parsed:
                unparsed += bool(line)
                continue
            elb, client, seen, version, cipher, kex = parsed
            elb = key_elb if elb == "-" else elb
            verdict = grade(version, cipher, kex)
            if verdict is None or verdict[0] == "PASS":
                continue
            g = groups.setdefault(
                (source, elb, version, cipher, kex),
                {"count": 0, "clients": set(), "first_seen": seen, "last_seen": seen},
            )
            g["count"] += 1
            if len(g["clients"]) < SAMPLE_CLIENTS:
                g["clients"].add(client)
            g["first_seen"] = min(g["first_seen"], seen)
            g["last_seen"] = max(g["last_seen"], seen)
    if not keys:
        logger.warning("ELB_LOG_BUCKET is set but no ALB connection or NLB access logs were found in the window")
    if unparsed:
        logger.warning("%d ELB log line(s) did not parse and were not graded", unparsed)
    stats = {"elb_objects_read": len(keys), "elb_lines_unparsed": unparsed}
    return stats, [
        {
            "source": source,
            "subject": elb,
            "version": version,
            "cipher": cipher,
            "kex": kex,
            "count": g["count"],
            "first_seen": g["first_seen"],
            "last_seen": g["last_seen"],
            "detail": f"Sample clients: {', '.join(sorted(g['clients']))}",
        }
        for (source, elb, version, cipher, kex), g in groups.items()
    ]


# --- Security Hub -----------------------------------------------------------


def _iso(value):
    """NLB times carry no zone; ASFF wants one. None when the time is unknown."""
    if _absent(value):
        return None
    return value if value.endswith("Z") else f"{value}Z"


def to_finding(obs, verdict, partition, account, region, now):
    label, reasons = verdict
    key = "|".join([obs["source"], obs["subject"], str(obs["version"]), str(obs["cipher"]), str(obs["kex"])])
    if obs["source"] == "cloudtrail":
        resource = {"Type": "Other", "Id": obs["subject"] if obs["subject"] != "-" else f"unknown-principal/{account}"}
        who = f"Principal {obs['subject']} called AWS APIs"
    else:
        resource = {
            "Type": "AwsElbv2LoadBalancer",
            "Id": f"arn:{partition}:elasticloadbalancing:{region}:{account}:loadbalancer/{obs['subject']}",
        }
        who = f"Clients connected to load balancer {obs['subject']}"
    resource.update({"Partition": partition, "Region": region})
    description = (
        f"{who} {obs['count']} time(s) over {obs['version']}, cipher {obs['cipher']}, key exchange {obs['kex']}. "
        f"{'; '.join(reasons)}. {obs['detail']}. Source: {obs['source']} (NSA CSA PP-26-4956 action 6)."
    )
    finding = {
        "SchemaVersion": "2018-10-08",
        "Id": f"weak-tls/{obs['source']}/{hashlib.sha256(key.encode()).hexdigest()[:32]}",
        "ProductArn": f"arn:{partition}:securityhub:{region}:{account}:product/{account}/default",
        "GeneratorId": "weak-tls-traffic-detector",
        "AwsAccountId": account,
        "Types": ["Software and Configuration Checks/Industry and Regulatory Standards/NIST 800-53 Controls"],
        "CreatedAt": now,
        "UpdatedAt": now,
        "Severity": {"Label": "HIGH" if label == "FAIL" else "LOW"},
        "Title": f"{label}: weak or legacy TLS negotiated ({obs['source']})"[:256],
        "Description": description[:1024],
        "Compliance": {"Status": "FAILED" if label == "FAIL" else "WARNING"},
        "Resources": [resource],
        "ProductFields": {
            "tlsVersion": str(obs["version"]),
            "cipherSuite": str(obs["cipher"]),
            "keyExchange": str(obs["kex"]),
            "connections": str(obs["count"]),
        },
    }
    for field, value in (("FirstObservedAt", obs["first_seen"]), ("LastObservedAt", obs["last_seen"])):
        if _iso(value):
            finding[field] = _iso(value)
    return finding


def _import(findings):
    for i in range(0, len(findings), BATCH):
        result = securityhub.batch_import_findings(Findings=findings[i : i + BATCH])
        if result.get("FailedCount"):
            raise RuntimeError(f"Security Hub rejected {result['FailedCount']} finding(s): {result['FailedFindings'][:3]}")


def lambda_handler(event, context):
    # arn:<partition>:lambda:<region>:<account>:function:<name>
    _, partition, _, region, account = context.invoked_function_arn.split(":")[:5]
    end = datetime.fromtimestamp(int(time.time()), UTC)
    start = end - timedelta(hours=WINDOW_HOURS)
    now = end.strftime("%Y-%m-%dT%H:%M:%S.000Z")

    deadline = time.time() + context.get_remaining_time_in_millis() / 1000 - QUERY_MARGIN_SECONDS
    observations = cloudtrail_observations(int(start.timestamp()), int(end.timestamp()), deadline)
    elb_stats = {}
    if ELB_LOG_BUCKET:
        elb_stats, elb_obs = elb_observations(account, region, start, end)
        observations += elb_obs

    findings, counts = [], {"FAIL": 0, "WARN": 0, "PASS": 0}
    for obs in observations:
        verdict = grade(obs["version"], obs["cipher"], obs["kex"])
        if verdict is None:
            continue
        counts[verdict[0]] += 1
        if verdict[0] != "PASS":
            findings.append(to_finding(obs, verdict, partition, account, region, now))
    _import(findings)
    logger.info("Imported %d finding(s): %s", len(findings), counts)
    return {"statusCode": 200, "body": json.dumps({"finding_count": len(findings), "grades": counts, **elb_stats})}
