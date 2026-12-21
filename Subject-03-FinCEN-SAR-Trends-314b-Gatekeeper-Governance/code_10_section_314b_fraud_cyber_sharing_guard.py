# Topic: Section 314(b) Fraud & IP Telemetry Sharing Guard (June 2026)
# Keywords/Synonyms: 314b Fraud Sharing, IP Telemetry, Video Footage Exchange
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [5, 6]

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

def validate_314b_evidence_payload(purpose, has_suspicion, discloses_sar):
    allowed = {'MONEY_LAUNDERING', 'TERRORIST_FINANCING', 'SUSPECTED_FRAUD', 'SUA_NEXUS'}
    if str(purpose).upper() not in allowed or not has_suspicion:
        raise ValueError('June 2026 314(b) Error: Reasonable suspicion of ML, TF, Fraud, or SUA required.')
    if discloses_sar:
        raise ValueError('31 U.S.C. 5318(g)(2) Violation: Never disclose SAR filing existence in 314(b).')
    return {'purpose': str(purpose).upper(), 'safe_harbor': True}

def provision_314b_exchange_queue(ssm_client=None, param_name='/fincen/s3/c10'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c10"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
