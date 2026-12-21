# Topic: Decentralized Application (DApp) Money Transmission Liability vs Software Developer Guard
# Keywords/Synonyms: DApps, Decentralized Applications, Section 4.4, Section 5.2.2, FIN-2014-R007
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [2, 3]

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
            "Sid": "CVCDAppGovernanceParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def evaluate_dapp_regulatory_liability(actor_role, deploys_or_operates_transmission, collects_tx_fees):
    role = str(actor_role).strip().upper()
    if role == "PURE_DEVELOPER" and not deploys_or_operates_transmission and not collects_tx_fees:
        return {"money_transmitter": False, "authority": "FIN-2014-R007-Sec5.2.2"}
    if deploys_or_operates_transmission or collects_tx_fees:
        return {"money_transmitter": True, "authority": "FIN-2019-G001-Sec4.4"}
    raise ValueError("DApp actor role must specify deployment or fee-collection status.")

def deploy_dapp_guard_flag(ssm_client=None, param_name="/fincen/cvc/c10_dapp_liability"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="DAPP_OPERATOR_VS_DEV_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c10_dapp_liability"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_dapp_regulatory_liability("OPERATOR", True, True))
