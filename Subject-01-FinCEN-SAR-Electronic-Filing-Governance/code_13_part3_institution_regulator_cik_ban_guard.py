# Topic: FinCEN SAR Part III Regulator Selection & Item 51 CIK Identifier Prohibition Guard
# Keywords/Synonyms: Items 47-52 Institution Type, Primary Federal Regulator, CIK Prohibition, CRD IARD RSSD
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
VALID_REGULATORS = {"CFTC", "FRB", "FDIC", "IRS", "NCUA", "OCC", "SEC"}
VALID_ID_TYPES = {"CRD", "IARD", "NFA", "RSSD", "SEC"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartIIIRegulatorGuardParam",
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

def validate_part3_institution_profile(inst_category, other_desc, regulator, id_type, id_value):
    if inst_category == "OTHER" and not other_desc:
        raise ValueError("Item 47 Violation: Description required when selecting 'Other' institution type.")
    if regulator not in VALID_REGULATORS:
        raise ValueError(f"Item 48 Violation: Regulator '{regulator}' must be one of {sorted(VALID_REGULATORS)}.")
    if id_type.upper() == "CIK":
        raise ValueError("Item 51 Violation: SEC CIK numbers are strictly prohibited in Item 51.")
    if id_type.upper() not in VALID_ID_TYPES or not str(id_value).strip():
        raise ValueError("Item 51 Violation: Valid CRD, IARD, NFA, RSSD, or SEC number required.")
    return {"regulator": regulator, "id_type": id_type.upper(), "id_value": str(id_value).strip()}

def deploy_regulator_policy(ssm_client=None, param_name="/fincen/sar/part3_regulator_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="CIK_BANNED_REGULATORS_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part3_regulator_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_part3_institution_profile("OTHER", "Non-bank Residential Mortgage Lender", "FRB", "RSSD", "987654"))
