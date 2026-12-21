# Topic: FinCEN CTR General Instruction 15 Prohibited Words & Known Customer Phrase Ban Guard
# Keywords/Synonyms: Instruction 15, Prohibited Words CTR, Known Customer Ban, Signature Card on File
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [2, 3, 5]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
CTR_PROHIBITED_TERMS = {
    "AKA", "COMPUTER GENERATED", "CUSTOMER", "DBA", "KNOWN CUSTOMER",
    "NON CUSTOMER", "NONE", "NOT APPLICABLE", "OTHER", "SAME",
    "SAME AS ABOVE", "SEE ABOVE", "SIGNATURE CARD", "SIGNATURE CARD ON FILE",
    "T/A", "UNKNOWN", "VARIOUS", "XX"
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRSanitizerGuardParam",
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

def validate_ctr_text_field(field_name, raw_value):
    cleaned = raw_value.strip().upper()
    if cleaned in CTR_PROHIBITED_TERMS:
        raise ValueError(f"Instruction 15 Violation: Prohibited term '{raw_value}' blocked in {field_name}.")
    return {"field": field_name, "value": raw_value.strip()}

def deploy_ctr_sanitizer_flag(ssm_client=None, param_name="/fincen/ctr/instruction15_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="15_PROHIBITED_PHRASES_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/instruction15_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_text_field("Item8_AlternateName", "GLOBAL IMPORTS LLC"))
