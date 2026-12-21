# Topic: FinCEN SAR Part III Financial Loss Cap, Max-99 Branches & Independent Agent Guard
# Keywords/Synonyms: Item 63 Financial Loss Cap, Items 64-70 99 Branches, Independent Agent Separate Part III
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartIIIBranchLossParam",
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

def validate_part3_loss_and_branches(total_suspicious_usd, institution_loss_usd, branch_count, has_independent_agent=False):
    if institution_loss_usd < 0 or institution_loss_usd > total_suspicious_usd:
        raise ValueError("Item 63 Violation: Institution financial loss cannot exceed Item 26 total suspicious amount.")
    if branch_count > 99:
        raise ValueError("Items 64-70 Violation: Maximum 99 branch locations permitted per Part III.")
    return {
        "item63_loss_usd": institution_loss_usd,
        "branch_count": branch_count,
        "separate_part3_required_for_agent": has_independent_agent
    }

def deploy_branch_loss_guard(ssm_client=None, param_name="/fincen/sar/part3_branch_loss_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="LOSS_CAP_MAX99_BRANCHES", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part3_branch_loss_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_part3_loss_and_branches(50000.0, 12000.0, 4, has_independent_agent=True))
