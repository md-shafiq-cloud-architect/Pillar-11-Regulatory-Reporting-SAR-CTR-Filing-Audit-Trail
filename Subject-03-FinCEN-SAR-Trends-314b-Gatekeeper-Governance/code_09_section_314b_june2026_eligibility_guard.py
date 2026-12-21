# Topic: Section 314(b) June 2026 Eligibility & Gatekeeper Block Guard
# Keywords/Synonyms: Section 314b, 31 CFR 1010.540, June 12 2026 Fact Sheet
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

def verify_314b_counterparty(sector, sender_registered, recipient_active):
    eligible = {'BANK', 'CASINO', 'MSB', 'BROKER_DEALER', 'MUTUAL_FUND', 'INSURANCE', 'FCM'}
    if str(sector).upper() not in eligible:
        raise ValueError('31 CFR 1010.540 Violation: Non-financial gatekeepers barred from 314(b).')
    if not sender_registered or not recipient_active:
        raise ValueError('June 2026 Fact Sheet Error: Active FI Portal notice required for both parties.')
    return {'safe_harbor': '31-CFR-1010.540-ACTIVE', 'sector': str(sector).upper()}

def deploy_314b_registry_flag(ssm_client=None, param_name='/fincen/s3/c09'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c09"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
