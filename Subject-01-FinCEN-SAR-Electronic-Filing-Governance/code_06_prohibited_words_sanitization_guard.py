# Topic: FinCEN General Instruction 11 Prohibited Words & Non-Printable Character Guard
# Keywords/Synonyms: Instruction 11, Prohibited Words, AKA UNKNOWN NONE, XML Schema v1.7 Sanitizer
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1, 2, 3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
PROHIBITED_TERMS = {
    "AKA", "COMPUTER GENERATED", "CUSTOMER", "DBA", "NON CUSTOMER", "NONE",
    "NOT APPLICABLE", "OTHER", "SAME", "SAME AS ABOVE", "SEE ABOVE",
    "SEE NARRATIVE", "SIGNATURE CARD", "T/A", "UNKNOWN", "VARIOUS", "XX"
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SARFieldSanitizerConfig",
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

def validate_non_narrative_field(field_name, value):
    if value != value.strip() or any(ord(ch) < 32 for ch in value):
        raise ValueError(f"XML Schema v1.7 Fatal Error: Leading/trailing spaces or control chars in {field_name}.")
    normalized = value.upper()
    if normalized in PROHIBITED_TERMS:
        raise ValueError(f"Instruction 11 Violation: Prohibited term '{value}' blocked in {field_name}.")
    return {"field": field_name, "validated_value": value}

def deploy_sanitizer_flag(ssm_client=None, param_name="/fincen/sar/instruction11_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="17_PROHIBITED_TERMS_BLOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/instruction11_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_non_narrative_field("Item6_AlternateName", "JOHNSON TRADING"))
