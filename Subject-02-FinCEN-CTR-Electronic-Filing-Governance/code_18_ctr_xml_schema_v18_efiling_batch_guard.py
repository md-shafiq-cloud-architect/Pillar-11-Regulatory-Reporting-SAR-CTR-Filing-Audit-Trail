# Topic: FinCEN CTR XML Schema 2.0 (Version 1.8 | August 2021) EFilingBatchXML (CTRX) Guard
# Keywords/Synonyms: FinCEN CTR XML Schema 2.0 v1.8, FormTypeCode CTRX, Retirement of 1050-Byte Flat File
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 6]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRXMLBatchStagingBucket",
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

def validate_ctrx_xml_envelope(xml_payload):
    if len(xml_payload) == 1050 and xml_payload.startswith("1A"):
        raise ValueError("Schema 2.0 Violation: 1,050-byte ASCII fixed-width flat files are permanently retired.")
    if "<EFilingBatchXML" not in xml_payload or 'FormTypeCode="CTRX"' not in xml_payload:
        raise ValueError("CTR XML Schema v1.8 Error: Root EFilingBatchXML with FormTypeCode='CTRX' required.")
    return {"schema": "CTR-XML-2.0-v1.8", "form_type": "CTRX", "status": "VALID"}

def provision_ctrx_staging_bucket(s3_client=None, bucket_name="fincen-ctrx-xml-staging-123456789012"):
    verify_account_lock()
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        buckets = [b["Name"] for b in s3.list_buckets().get("Buckets", [])]
        if bucket_name not in buckets:
            s3.create_bucket(Bucket=bucket_name)
        return {"bucket": bucket_name}
    except ClientError as exc:
        raise RuntimeError(f"S3 failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(s3_client=None, bucket_name="fincen-ctrx-xml-staging-123456789012"):
    s3 = s3_client or boto3.client("s3", region_name="us-east-1")
    try:
        s3.delete_bucket(Bucket=bucket_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    return True

if __name__ == "__main__":
    sample_xml = '<EFilingBatchXML FormTypeCode="CTRX"><Activity><Party/></Activity></EFilingBatchXML>'
    print(validate_ctrx_xml_envelope(sample_xml))
