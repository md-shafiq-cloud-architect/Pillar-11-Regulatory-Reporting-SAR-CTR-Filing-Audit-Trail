# Topic: FinCEN CTR Whole-Dollar Round-Up & Item 25 / Item 27 Sub-Item Reconciliation Guard
# Keywords/Synonyms: Instruction 13 Round Up, Item 25 Total Cash In, Item 27 Total Cash Out, C342 C343
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [2, 4, 5]

import math
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRMathReconciliationParam",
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

def round_up_whole_dollar(amount):
    if amount < 0:
        raise ValueError("Monetary amount cannot be negative.")
    return int(math.ceil(round(amount, 4)))

def reconcile_ctr_cash_totals(item25_total, sub_in_list, item27_total, sub_out_list):
    if item25_total == 0 and item27_total == 0:
        raise ValueError("Error C312*: Both Total Cash-in (Item 25) and Total Cash-out (Item 27) cannot be zero.")
    if item25_total != sum(sub_in_list):
        raise ValueError("Error C342*: Item 25 Total Cash-in must equal sum of Items 25a-25z.")
    if item27_total != sum(sub_out_list):
        raise ValueError("Error C343*: Item 27 Total Cash-out must equal sum of Items 27a-27z.")
    return {"item25_verified": item25_total, "item27_verified": item27_total}

def deploy_math_guard_flag(ssm_client=None, param_name="/fincen/ctr/math_roundup_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="CEIL_ROUNDUP_C342_C343", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/math_roundup_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    val = round_up_whole_dollar(15265.25)
    print(reconcile_ctr_cash_totals(val, [10000, 5266], 0, []))
