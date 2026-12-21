# Topic: FinCEN CTR 15-Calendar-Day Filing Deadline, 60-Day Backfiling & 5-Year Retention Guard
# Keywords/Synonyms: 15 Day Deadline, 60 Day FinCEN Backfiling, 5 Year Retention, 31 CFR 1010.306
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 4]

from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRRetentionVaultGuard",
            "Effect": "Allow",
            "Action": ["s3:CreateBucket", "s3:PutBucketVersioning", "s3:DeleteBucket", "s3:ListAllMyBuckets"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_ctr_sla_and_retention(tx_iso, filing_iso, is_fincen_backfiling=False, retention_years=5):
    tx_dt = datetime.fromisoformat(tx_iso).replace(tzinfo=timezone.utc)
    file_dt = datetime.fromisoformat(filing_iso).replace(tzinfo=timezone.utc)
    elapsed = (file_dt - tx_dt).days
    if elapsed < 0:
        raise ValueError("Item 23 Violation: Transaction date cannot be after filing date.")
    limit = 60 if is_fincen_backfiling else 15
    if elapsed > limit:
        raise ValueError(f"SLA Breach: {elapsed} days exceeds {limit}-day FinCEN CTR filing limit.")
    if retention_years < 5:
        raise ValueError("31 CFR 1010.430 Violation: CTR copies and records must be kept for 5 years.")
    return {"elapsed_days": elapsed, "limit_days": limit, "retention_years": retention_years}

def provision_ctr_retention_bucket(s3_client=None, bucket_name="fincen-ctr-5yr-vault-123456789012"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if bucket_name not in buckets:
            s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
        return {"bucket": bucket_name}
    except ClientError as exc:
        raise RuntimeError(f"S3 error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None, bucket_name="fincen-ctr-5yr-vault-123456789012"):
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_sla_and_retention("2026-11-01", "2026-11-14", False, 5))
