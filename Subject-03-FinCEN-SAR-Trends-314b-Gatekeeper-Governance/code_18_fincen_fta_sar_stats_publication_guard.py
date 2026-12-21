# Topic: FinCEN Financial Trend Analyses (FTA) & SAR Stats Ingestion Guard
# Keywords/Synonyms: SAR Activity Review Issue 23 Retired, Financial Trend Analyses FTA, SAR Stats
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [1, 8]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FinCENSAR314bGovernanceGuard",
            "Effect": "Allow",
            "Action": [
                "ssm:PutParameter",
                "ssm:DeleteParameter",
                "ssm:DescribeParameters"
            ],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_fincen_intelligence_feed(series_type, pub_year):
    series = str(series_type).strip().upper()
    if series == 'SAR_ACTIVITY_REVIEW' and int(pub_year) > 2013:
        raise ValueError('Lifecycle Error: SAR Activity Review retired after Issue 23 (May 2013).')
    if series not in {'FINANCIAL_TREND_ANALYSIS', 'SAR_STATS', 'FINCEN_ADVISORY', 'SAR_ACTIVITY_REVIEW'}:
        raise ValueError('Invalid FinCEN intelligence feed series.')
    return {'status': 'VERIFIED_SOURCE', 'series': series}

def provision_intel_feed_bucket(ssm_client=None, param_name='/fincen/s3/c18'):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(
                Name=param_name,
                Value="HARDENED_FINCEN_GOVERNANCE_ACTIVE",
                Type="String",
                Overwrite=True
            )
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM operation failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c18"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
