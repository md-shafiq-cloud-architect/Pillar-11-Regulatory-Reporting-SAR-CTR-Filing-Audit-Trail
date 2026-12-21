# Topic: FinCEN CTR Part I Individual Cash-In (Item 21) & Cash-Out (Item 22) Cap Guard
# Keywords/Synonyms: Item 21 Individual Cash In, Item 22 Individual Cash Out, Max 999 Persons
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 3, 6]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRPersonCashCapParam",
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

def validate_person_cash_limits(person_count, person_in_usd, total_in_usd, person_out_usd, total_out_usd):
    if person_count < 1 or person_count > 999:
        raise ValueError("Record 4A Limit Violation: A single CTR allows 1 to 999 person records.")
    if person_in_usd > total_in_usd or person_out_usd > total_out_usd:
        raise ValueError("Items 21-22 Violation: Individual cash-in/out cannot exceed Part II total cash-in/out.")
    return {"person_count": person_count, "item21_in": person_in_usd, "item22_out": person_out_usd}

def deploy_person_cap_flag(ssm_client=None, param_name="/fincen/ctr/person_cash_cap_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="MAX999_PERSONS_ITEMS21_22", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/person_cash_cap_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_person_cash_limits(2, 12000, 15000, 0, 0))
