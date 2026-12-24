"""Empty every S3 bucket that a proof stack's Terraform state owns (all versions and delete markers).

Usage: python empty_stack_buckets.py <stack-dir> <aws-profile> [<aws-profile> ...]
Only buckets in that stack's state are touched; nothing else in the account.
Give one profile per account the stack has buckets in: each bucket is emptied
with the profile whose account owns it, and an unclaimed bucket is an error.
"""
import json
import os
import subprocess
import sys

import boto3

stack, profiles = sys.argv[1], sys.argv[2:]
if not profiles:
    sys.exit(__doc__)
os.environ["AWS_USE_FIPS_ENDPOINT"] = "true"
state = json.loads(subprocess.check_output(["terraform", "show", "-json"], cwd=stack))


def buckets(module):
    for r in module.get("resources", []):
        if r["type"] == "aws_s3_bucket" and r["mode"] == "managed":
            yield r["values"]["bucket"]
    for child in module.get("child_modules", []):
        yield from buckets(child)


names = sorted(set(buckets(state.get("values", {}).get("root_module", {}))))
left = set(names)
for profile in profiles:
    s3 = boto3.Session(profile_name=profile, region_name="us-gov-west-1").resource("s3")
    for name in sorted(left & {b.name for b in s3.buckets.all()}):
        s3.Bucket(name).object_versions.delete()
        left.discard(name)
        print(f"emptied {name}")
if not names:
    print("no buckets in state")
if left:
    sys.exit(f"NOT emptied, no given profile's account owns: {', '.join(sorted(left))}")
