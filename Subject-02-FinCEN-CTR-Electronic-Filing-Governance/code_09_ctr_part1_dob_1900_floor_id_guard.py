# Topic: FinCEN CTR Part I DOB (1900 Floor & Unknown Rule) & Item 20 ID Verification Guard
# Keywords/Synonyms: Item 17 DOB MMDDCCYY, Error C418 Year 1900, Item 20 ID Verification, Error C422
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [3, 4, 5, 6]

import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRPartIDobIdParam",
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

def validate_ctr_dob_and_id(dob_mmddccyy, dob_unknown, id_type, id_number, issuer_country):
    if dob_unknown:
        if dob_mmddccyy != "":
            raise ValueError("Item 17 Violation: Leave DOB blank when Unknown box is checked.")
    else:
        if not re.fullmatch(r"\d{8}", dob_mmddccyy) or int(dob_mmddccyy[4:]) < 1900:
            raise ValueError("Error C418 Violation: DOB must be MMDDCCYY and year >= 1900.")
    if not id_type or not str(id_number).strip() or len(str(id_number).strip()) > 24:
        raise ValueError("Error C422* Violation: Government/corporate ID type and max-24 char number required.")
    if len(issuer_country.strip()) != 2:
        raise ValueError("Item 20 Violation: 2-letter ISO country code required for ID issuer.")
    return {"dob": dob_mmddccyy or "UNKNOWN", "id_type": id_type, "issuer": issuer_country.upper()}

def deploy_dob_id_flag(ssm_client=None, param_name="/fincen/ctr/part1_dob_id_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="DOB1900_ID24_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/part1_dob_id_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_dob_and_id("02001978", False, "PASSPORT", "P987654321", "GB"))
