# Topic: FinCEN SAR Part I NAICS Occupation, TIN Type & Discrete/Batch DOB Format Guard
# Keywords/Synonyms: Item 7 NAICS, Items 13-14 TIN, Item 15 Foreign ID, Item 16 DOB MMDDCCYY
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [2]

import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartIIdentityValidatorParam",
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

def validate_subject_identity_fields(naics_code, tin_type, dob_str, filing_mode="DISCRETE", country_code="US"):
    if not re.fullmatch(r"\d{2,6}", str(naics_code)):
        raise ValueError("Item 7 Violation: Valid 2-to-6 digit numeric NAICS code is required.")
    if tin_type not in {"EIN", "SSN-ITIN", "FOREIGN"}:
        raise ValueError("Item 14 Violation: TIN type must be EIN, SSN-ITIN, or FOREIGN.")
    pattern = r"^\d{2}/\d{2}/\d{4}$" if filing_mode == "DISCRETE" else r"^\d{8}$"
    if not re.fullmatch(pattern, dob_str):
        raise ValueError(f"Item 16 Violation: Invalid DOB format '{dob_str}' for {filing_mode} filing.")
    if len(country_code) != 2 or not country_code.isalpha():
        raise ValueError("Item 15 Violation: ISO 3166-1 alpha-2 country code required (e.g., GB, US).")
    return {"naics": naics_code, "tin_type": tin_type, "dob": dob_str, "country": country_code.upper()}

def register_identity_schema_lock(ssm_client=None, param_name="/fincen/sar/part1_identity_rules"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        names = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in names:
            ssm.put_parameter(Name=param_name, Value="NAICS_TIN_DOB_ISO2_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part1_identity_rules"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_subject_identity_fields("522110", "FOREIGN", "00/00/1985", "DISCRETE", "GB"))
