# Topic: Sub-$10,000 Cash Structuring & Under-Invoicing Guard
# Keywords/Synonyms: Sub-10000 Structuring, 31 USC 5324, Under-Invoiced Vehicles
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [6, 7]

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

def detect_sub10k_structuring_cluster(deposits_usd, invoice_usd=None, market_usd=None):
    if invoice_usd and market_usd and invoice_usd < (market_usd * 0.75):
        raise ValueError('TBML Alert: Asset invoice understated to evade Form 8300 or CTR.')
    if len([d for d in deposits_usd if 8000.0 <= d <= 10000.0]) >= 3:
        raise ValueError('31 U.S.C. 5324 Alert: Repeated $8,000-$10,000 structuring deposits detected.')
    return {'deposit_count': len(deposits_usd), 'total_usd': sum(deposits_usd)}

def deploy_sub10k_guard_flag(ssm_client=None, param_name='/fincen/s3/c13'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c13"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
