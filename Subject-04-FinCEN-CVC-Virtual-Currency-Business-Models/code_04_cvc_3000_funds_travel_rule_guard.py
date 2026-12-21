# Topic: CVC $3,000 Funds Transfer Recordkeeping & Funds Travel Rule Guard (31 CFR 1010.410)
# Keywords/Synonyms: Funds Travel Rule, 31 CFR 1010.410e, 31 CFR 1010.410f, 3000 CVC Transfer
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [1, 2]

DEFAULT_REGION = "us-east-1"
AUDIT_METADATA = {
    "standard": "FinCEN-FIN-2019-G001-BSA-Compliance",
    "environment": "hardened-production-guard",
    "zero_trust_account_lock": True
}

def get_audit_metadata():
    return dict(AUDIT_METADATA)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CVCTravelRuleParam",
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

def enforce_cvc_travel_rule(amount_usd, originator_info_present, beneficiary_info_transmitted):
    if amount_usd < 0:
        raise ValueError("CVC transfer value cannot be negative.")
    if amount_usd >= 3000.0:
        if not originator_info_present:
            raise ValueError("31 CFR 1010.410(e) Violation: Originator recordkeeping required at >=$3,000.")
        if not beneficiary_info_transmitted:
            raise ValueError("31 CFR 1010.410(f) Violation: Travel Rule payload must transmit to next institution.")
    return {"amount_usd": amount_usd, "travel_rule_triggered": amount_usd >= 3000.0}

def deploy_travel_rule_flag(ssm_client=None, param_name="/fincen/cvc/c04_travel_rule_3k"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="TRAVEL_RULE_3000_USD_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c04_travel_rule_3k"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(enforce_cvc_travel_rule(4500.0, True, True))
