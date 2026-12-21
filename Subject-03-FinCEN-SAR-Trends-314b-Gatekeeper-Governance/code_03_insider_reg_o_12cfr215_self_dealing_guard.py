# Topic: Depository Insider Self-Dealing & Regulation O (12 CFR 215) Guard
# Keywords/Synonyms: Regulation O, 12 CFR 215, Insider Abuse, Self-Dealing
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [2, 3]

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

def evaluate_insider_reg_o_compliance(party_role, board_approved, preferential_terms, benefit_usd):
    iap = {'DIRECTOR', 'EXECUTIVE_OFFICER', 'PRINCIPAL_SHAREHOLDER', 'EMPLOYEE', 'AGENT', 'OFFICER'}
    role = str(party_role).strip().upper()
    if role in iap and (preferential_terms or not board_approved or benefit_usd > 0):
        raise ValueError('12 CFR 215 (Reg O) Violation: Unapproved or preferential insider transaction.')
    return {'role': role, 'reg_o_compliant': True, 'zero_dollar_threshold': True}

def deploy_reg_o_flag(ssm_client=None, param_name='/fincen/s3/c03'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c03"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
