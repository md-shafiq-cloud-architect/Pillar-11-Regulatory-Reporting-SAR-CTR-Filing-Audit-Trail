# Topic: FinCEN SAR Part I Insider Relationship, Termination Date & Account Role Guard
# Keywords/Synonyms: Items 20-23 Insider Relationship, Item 24 Account Status, Item 25 Purchaser Payee
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [2]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
INSIDER_ROLES = {"DIRECTOR", "EMPLOYEE", "OFFICER", "CONTROLLING_SHAREHOLDER"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "InsiderGovernanceAuditParam",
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

def validate_insider_and_account_role(relationship_role, employment_status, action_date, tx_role, stolen_card=False):
    role_upper = relationship_role.upper()
    if role_upper in INSIDER_ROLES and employment_status in {"TERMINATED", "SUSPENDED", "RESIGNED"} and not action_date:
        raise ValueError("Item 23 Violation: Termination/suspension date is mandatory for insider status change.")
    if tx_role.upper() not in {"PURCHASER_SENDER", "PAYEE_RECEIVER", "BOTH"}:
        raise ValueError("Item 25 Violation: Subject transaction role must be Purchaser/Sender or Payee/Receiver.")
    return {
        "is_insider": role_upper in INSIDER_ROLES,
        "joint_sar_allowed": role_upper not in INSIDER_ROLES,
        "item24_stolen_card_narrative_required": stolen_card
    }

def deploy_insider_audit_flag(ssm_client=None, param_name="/fincen/sar/insider_role_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="ITEMS_20_25_GOVERNANCE_ACTIVE", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/insider_role_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_insider_and_account_role("EMPLOYEE", "TERMINATED", "2026-11-15", "PURCHASER_SENDER", True))
