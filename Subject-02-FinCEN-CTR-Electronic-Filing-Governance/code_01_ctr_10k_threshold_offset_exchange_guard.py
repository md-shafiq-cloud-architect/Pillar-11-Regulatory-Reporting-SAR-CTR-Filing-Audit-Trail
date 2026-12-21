# Topic: FinCEN CTR Over-$10,000 Cash Threshold, No-Offset & Currency Exchange Rule Guard
# Keywords/Synonyms: 31 CFR 1010.311, Over 10000 Cash, No Offset Rule, Currency Exchange Dual Side
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 4, 5]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRThresholdAuditParam",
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

def evaluate_ctr_cash_threshold(cash_in_usd, cash_out_usd, fx_exchange_usd=0.0):
    if cash_in_usd < 0 or cash_out_usd < 0 or fx_exchange_usd < 0:
        raise ValueError("Cash amounts cannot be negative.")
    total_in = cash_in_usd + fx_exchange_usd
    total_out = cash_out_usd + fx_exchange_usd
    in_reportable = total_in > 10000.0
    out_reportable = total_out > 10000.0
    if not (in_reportable or out_reportable) and abs(total_in - total_out) > 10000.0:
        raise ValueError("Instruction 14 Violation: Cash-in and cash-out must never be offset.")
    return {
        "total_cash_in": total_in,
        "total_cash_out": total_out,
        "ctr_required": in_reportable or out_reportable
    }

def deploy_ctr_threshold_flag(ssm_client=None, param_name="/fincen/ctr/threshold_10k_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="OVER_10K_NO_OFFSET_FX_DUAL", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/threshold_10k_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_ctr_cash_threshold(6000.0, 4000.0, 5000.0))
