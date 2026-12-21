# Topic: FinCEN CTR Sole Proprietorship & DBA Reporting (FIN-2020-R001) Enforcement Guard
# Keywords/Synonyms: FIN-2020-R001, Sole Proprietorship CTR, DBA Item 8, Owner Personal Identity
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [5, 6]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SolePropFIN2020R001Param",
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

def validate_sole_proprietorship_part1(owner_name, owner_dob, owner_gender, dba_names):
    if not owner_name.strip() or not owner_dob.strip() or not owner_gender.strip():
        raise ValueError("FIN-2020-R001 Violation: Sole proprietor owner name, DOB, and gender are mandatory.")
    if not dba_names or any(not d.strip() for d in dba_names):
        raise ValueError("FIN-2020-R001 Violation: At least one valid DBA name is required in Item 8.")
    return {
        "ruling": "FIN-2020-R001",
        "owner": owner_name.strip(),
        "required_part1_blocks": len(dba_names)
    }

def deploy_sole_prop_flag(ssm_client=None, param_name="/fincen/ctr/fin2020_r001_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="FIN_2020_R001_MULTI_DBA_PART1", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/fin2020_r001_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_sole_proprietorship_part1("Rahim Uddin", "19820514", "M", ["Dhaka Mart", "Star Grill"]))
