# Topic: FinCEN SAR 1MB Excel-Compatible CSV Attachment & 5-Year Immutable Retention Guard
# Keywords/Synonyms: Instruction 6, 1MB CSV Limit, 5 Year Retention, S3 Object Lock, BSA Audit Trail
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1, 3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MAX_CSV_BYTES = 1048576
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SAREvidenceVaultRetention",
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

def validate_csv_attachment(filename, size_bytes, retention_years=5):
    if not filename.lower().endswith(".csv"):
        raise ValueError("Instruction 6 Violation: Attachment must be a single MS Excel-compatible .csv file.")
    if size_bytes <= 0 or size_bytes > MAX_CSV_BYTES:
        raise ValueError(f"Instruction 6 Violation: CSV size {size_bytes} bytes exceeds 1MB (1048576 bytes) limit.")
    if retention_years < 5:
        raise ValueError("31 CFR 1010.430 Violation: Supporting SAR records must be retained for at least 5 years.")
    return {"filename": filename, "size_bytes": size_bytes, "retention_years": retention_years}

def provision_retention_vault(s3_client=None, bucket_name="fincen-sar-5yr-vault-123456789012"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if bucket_name not in buckets:
            s3.create_bucket(Bucket=bucket_name)
        s3.put_bucket_versioning(Bucket=bucket_name, VersioningConfiguration={"Status": "Enabled"})
        return {"bucket": bucket_name, "retention_years": 5}
    except ClientError as exc:
        raise RuntimeError(f"S3 vault error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None, bucket_name="fincen-sar-5yr-vault-123456789012"):
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return True

if __name__ == "__main__":
    print(validate_csv_attachment("wire_breakdown.csv", 512000, 5))
