# Topic: FinCEN SAR Monetary Thresholds & Zero-Dollar Insider Abuse Enforcement Guard
# Keywords/Synonyms: 5000 Threshold, 2000 MSB, 25000 Unknown Suspect, Insider Abuse, Joint SAR Ban
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1, 2]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SARThresholdAuditParam",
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

def evaluate_sar_requirement(institution_type, amount_usd, suspect_known=True, insider_involved=False, is_joint=False):
    if amount_usd < 0:
        raise ValueError("Transaction amount cannot be negative.")
    if insider_involved and is_joint:
        raise ValueError("Instruction 5 Violation: Joint SAR filing is prohibited when an insider is involved.")
    if insider_involved:
        return {"sar_required": True, "threshold_usd": 0, "reason": "INSIDER_ABUSE_ANY_AMOUNT"}
    if institution_type == "MSB":
        threshold = 2000.0
    elif not suspect_known:
        threshold = 25000.0
    else:
        threshold = 5000.0
    return {"sar_required": amount_usd >= threshold, "threshold_usd": threshold, "amount_usd": amount_usd}

def register_threshold_policy(ssm_client=None, param_name="/fincen/sar/threshold_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="BANK_5K_MSB_2K_UNKNOWN_25K", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM registration failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/threshold_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_sar_requirement("BANK", 100.0, True, True, False))
