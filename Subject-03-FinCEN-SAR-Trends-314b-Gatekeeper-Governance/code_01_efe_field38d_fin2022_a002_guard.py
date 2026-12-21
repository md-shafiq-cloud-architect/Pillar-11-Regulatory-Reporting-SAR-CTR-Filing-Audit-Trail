# Topic: Elder Financial Exploitation Field 38(d) & EFE FIN-2022-A002 Guard
# Keywords/Synonyms: EFE, Field 38d, FIN-2022-A002, 833-FRAUD-11
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [1, 5, 7]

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

def validate_efe_sar_filing(victim_age, field38d_checked, field2_note, narrative_text):
    if victim_age < 60:
        raise ValueError('FIN-2022-A002 Scope: Victim must be age 60 or older.')
    if not field38d_checked:
        raise ValueError('SAR Form Error: Field 38(d) Elder Financial Exploitation must be checked.')
    if 'EFE FIN-2022-A002' not in field2_note or 'EFE FIN-2022-A002' not in narrative_text:
        raise ValueError('Advisory Error: EFE FIN-2022-A002 required in Field 2 and Narrative.')
    return {'field38d': True, 'hotline': '833-FRAUD-11'}

def deploy_efe_guard_flag(ssm_client=None, param_name='/fincen/s3/c01'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c01"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
