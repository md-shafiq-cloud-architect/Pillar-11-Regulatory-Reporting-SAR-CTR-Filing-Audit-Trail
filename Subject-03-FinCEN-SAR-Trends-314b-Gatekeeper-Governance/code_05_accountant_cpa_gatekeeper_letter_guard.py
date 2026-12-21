# Topic: Accountant & CPA Gatekeeper Risk & Fiduciary Trust Guard
# Keywords/Synonyms: CPA Gatekeeper, FIN-2013-A001, Fiduciary Trustee
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [3, 4, 5]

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

def validate_cpa_gatekeeper_activity(license_active, income_verified, cpa_is_beneficiary):
    if not license_active:
        raise ValueError('Gatekeeper Fraud Alert: Inactive or forged CPA license.')
    if not income_verified or cpa_is_beneficiary:
        raise ValueError('Fiduciary / Mortgage Alert: Unverified CPA letter or trust self-dealing.')
    return {'gatekeeper_status': 'VERIFIED', 'risk_tier': 'FFIEC_PSP'}

def deploy_cpa_gatekeeper_flag(ssm_client=None, param_name='/fincen/s3/c05'):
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

def cleanup_resources(ssm_client=None, param_name="/fincen/s3/c05"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True
