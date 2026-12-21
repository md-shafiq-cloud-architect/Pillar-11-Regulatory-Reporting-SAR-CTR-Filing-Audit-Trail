# Topic: FinCEN CTR Part I Specific Occupation, 6-Digit NAICS & 25-Char Foreign TIN Guard
# Keywords/Synonyms: Item 9 NAICS, Vague Occupation Ban, Item 15 25-Digit Foreign TIN, Error C413 C414
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 3, 4, 5]

import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
VAGUE_OCCUPATIONS = {"BUSINESSMAN", "MERCHANT", "SELF-EMPLOYED", "SELF EMPLOYED", "OWNER"}
INVALID_TINS = {"000000000", "999999999", "123456789"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRPartIIdentityParam",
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

def validate_ctr_part1_occupation_and_tin(occupation, naics_code, tin_value, tin_type):
    if occupation.strip().upper() in VAGUE_OCCUPATIONS or not occupation.strip():
        raise ValueError("Item 9 Violation: Vague terms like businessman/merchant/self-employed are prohibited.")
    if not re.fullmatch(r"\d{6}", str(naics_code)):
        raise ValueError("Item 9 Violation: Exact 6-digit numeric NAICS code is required.")
    clean_tin = str(tin_value).strip()
    if clean_tin in INVALID_TINS or not (1 <= len(clean_tin) <= 25):
        raise ValueError("Error C413*/C414*: Invalid or dummy TIN blocked (max 25 chars for foreign TIN).")
    if tin_type not in {"EIN", "SSN-ITIN", "FOREIGN"}:
        raise ValueError("Item 16 Violation: TIN type must be EIN, SSN-ITIN, or FOREIGN.")
    return {"occupation": occupation.strip(), "naics": naics_code, "tin_type": tin_type}

def deploy_part1_tin_flag(ssm_client=None, param_name="/fincen/ctr/part1_tin_naics_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="NAICS6_TIN25_C414_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/part1_tin_naics_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_part1_occupation_and_tin("Cardiologist", "621111", "GB9988776655", "FOREIGN"))
