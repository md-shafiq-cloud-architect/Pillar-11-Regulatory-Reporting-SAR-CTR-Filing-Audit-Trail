# Topic: FinCEN CTR 8-Character Production TCC Validation & Test-Code Rejection Guard (Error F88)
# Keywords/Synonyms: Transmitter Control Code TCC, Error F88, Error T01-T12, Production TCC Lock
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 3]

import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRTCCProductionParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_production_tcc(tcc_code, transmitter_name, transmitter_tin):
    clean_tcc = str(tcc_code).strip().upper()
    if not re.fullmatch(r"P[A-Z0-9]{7}", clean_tcc) or "TEST" in clean_tcc:
        raise ValueError("Fatal Error F88: Valid 8-character production TCC (starting with 'P') required.")
    if not transmitter_name.strip() or not transmitter_tin.strip():
        raise ValueError("Transmitter Errors T01-T12: Transmitter legal name and TIN are mandatory.")
    return {"tcc": clean_tcc, "environment": "PRODUCTION"}

def deploy_tcc_guard_flag(ssm_client=None, param_name="/fincen/ctr/production_tcc_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="PROD_TCC_8CHAR_F88_GUARD", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/production_tcc_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_production_tcc("P1234567", "Acme Clearing Corp", "123456789"))
