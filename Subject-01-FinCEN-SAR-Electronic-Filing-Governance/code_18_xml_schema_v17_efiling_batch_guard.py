# Topic: FinCEN SAR XML Schema 2.0 (Version 1.7 | April 2026) EFilingBatchXML & 60MB Limit Guard
# Keywords/Synonyms: EFilingBatchXML, FormTypeCode SARX, XML Schema v1.7, 60MB Batch Limit, Fatal Error
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
MAX_BATCH_BYTES = 60 * 1024 * 1024
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BSAEFilingBatchGuard",
            "Effect": "Allow",
            "Action": ["s3:CreateBucket", "s3:DeleteBucket", "s3:ListAllMyBuckets"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_efiling_xml_batch(xml_payload, batch_size_bytes):
    if batch_size_bytes <= 0 or batch_size_bytes > MAX_BATCH_BYTES:
        raise ValueError("XML Schema v1.7 Fatal Error: Batch file size must be between 1 byte and 60MB.")
    if "<EFilingBatchXML" not in xml_payload or 'FormTypeCode="SARX"' not in xml_payload:
        raise ValueError("XML Schema v1.7 Fatal Error: Root EFilingBatchXML with FormTypeCode='SARX' is required.")
    if any(ord(ch) < 32 and ch not in ("\n", "\r", "\t") for ch in xml_payload):
        raise ValueError("XML Schema v1.7 Fatal Error: Non-printable control characters detected in XML batch.")
    return {"schema_version": "2.0-v1.7-April2026", "form_type": "SARX", "size_bytes": batch_size_bytes}

def provision_batch_staging_bucket(s3_client=None, bucket_name="fincen-sarx-batch-staging-123456789012"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if bucket_name not in buckets:
            s3.create_bucket(Bucket=bucket_name)
        return {"bucket": bucket_name, "schema": "SARX-v1.7"}
    except ClientError as exc:
        raise RuntimeError(f"S3 staging error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None, bucket_name="fincen-sarx-batch-staging-123456789012"):
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return True

if __name__ == "__main__":
    xml = '<EFilingBatchXML FormTypeCode="SARX"><Activity><CyberEventIndicators/></Activity></EFilingBatchXML>'
    print(validate_efiling_xml_batch(xml, len(xml.encode("utf-8"))))
