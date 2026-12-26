"""Offline checks for OpenTofu plan JSON. Never log values from the plan."""
import json
import sys

REQUIRED = {"Organization", "Application", "Environment", "Owner", "CostCenter",
            "DataClassification", "ManagedBy"}
REVIEW = {"aws_nat_gateway", "aws_eks_cluster", "aws_eip", "aws_vpc_endpoint",
          "aws_db_instance", "aws_instance", "aws_lb", "aws_rds_cluster"}

def violations(plan, environment):
    if environment not in {"dev", "uat", "prod"}:
        raise ValueError("Unknown deployment environment")
    if not plan.get("format_version", "").startswith("1.") or plan.get("errored"):
        raise ValueError("Unsupported or failed plan")
    if "resource_changes" not in plan and "planned_values" not in plan:
        raise ValueError("Missing plan body")
    for change in plan.get("resource_changes", []):
        body = change["change"]
        actions = body["actions"]
        if change["mode"] == "data" or actions == ["no-op"]:
            continue
        kind = change["type"]
        if "delete" in actions or "forget" in actions:
            yield "TF-007 destructive change"
        if kind.startswith(("aws_iam_", "aws_organizations_", "aws_ssoadmin_")):
            yield "SEC-010 reserved for platform"
        if "create" in actions and kind in REVIEW:
            yield "COST-005 requires cost review"
        after = body.get("after") or {}
        if kind in {"aws_db_instance", "aws_rds_cluster", "aws_instance", "aws_s3_bucket"} and after:
            tags = after.get("tags_all") or after.get("tags") or {}
            if not all(tags.get(key) for key in REQUIRED) or tags.get("Environment") != environment:
                yield "COST-001 missing tags or wrong environment"
        if kind in {"aws_db_instance", "aws_rds_cluster"} and after:
            if after.get("storage_encrypted") is not True:
                yield "SEC-009 database encryption required"
            if kind == "aws_db_instance" and after.get("publicly_accessible") is not False:
                yield "SEC-008 private database required"
            if environment == "prod" and after.get("deletion_protection") is not True:
                yield "TF-010 production deletion protection required"

if __name__ == "__main__":
    failures = sorted(set(violations(json.load(sys.stdin), sys.argv[1])))
    for failure in failures:
        print(failure, file=sys.stderr)
    sys.exit(bool(failures))
