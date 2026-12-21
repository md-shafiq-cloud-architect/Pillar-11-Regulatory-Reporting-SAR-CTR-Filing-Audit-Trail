# Topic: FinCEN CTR Part III Regulator Code (Item 29 IRS Default) & Max-999 Branch Guard
# Keywords/Synonyms: Record 2B Branch Location, Item 29 Primary Regulator IRS D, Max 999 Branches
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 4, 6]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
REGULATOR_CODES = {"A": "CFTC", "B": "FRB", "C": "FDIC", "D": "IRS", "E": "NCUA", "F": "OCC", "G": "SEC"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRPartIIIRegulatorParam",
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

def validate_ctr_branch_and_regulator(regulator_code, branch_count, legal_name, ein_9digit):
    code = (regulator_code or "D").upper()
    if code not in REGULATOR_CODES:
        raise ValueError("Error C201* Violation: Invalid Primary Federal Regulator code (defaults to 'D' IRS).")
    if branch_count < 1 or branch_count > 999:
        raise ValueError("Record 2B Limit Violation: Branch count must be between 1 and 999.")
    if not legal_name.strip() or len(str(ein_9digit).strip()) != 9:
        raise ValueError("Errors C203*/C204*: Branch legal name and 9-digit EIN are mandatory.")
    return {"regulator": REGULATOR_CODES[code], "branch_count": branch_count}

def deploy_part3_branch_flag(ssm_client=None, param_name="/fincen/ctr/part3_regulator_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="REGULATOR_IRS_DEFAULT_MAX999", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/part3_regulator_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_branch_and_regulator("", 3, "Metro Currency Exchange", "123456789"))
