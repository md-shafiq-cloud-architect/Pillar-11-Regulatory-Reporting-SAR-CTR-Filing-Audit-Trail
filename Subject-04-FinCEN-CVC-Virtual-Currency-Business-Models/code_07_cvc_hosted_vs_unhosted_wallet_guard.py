# Topic: CVC Hosted vs Unhosted Wallet Provider Four-Factor Custody Classification Guard
# Keywords/Synonyms: Hosted Wallet, Unhosted Wallet, Four Factors Custody, Section 4.2.1 FIN-2019-G001
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [2]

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
            "Sid": "CVCWalletCustodyParam",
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

def evaluate_wallet_custody_model(holds_customer_keys, executes_on_behalf, user_controls_keys_directly):
    if holds_customer_keys or executes_on_behalf:
        return {
            "wallet_type": "HOSTED_WALLET_PROVIDER",
            "money_transmitter": True,
            "authority": "FIN-2019-G001-Sec4.2.1"
        }
    if user_controls_keys_directly and not holds_customer_keys:
        return {
            "wallet_type": "UNHOSTED_WALLET",
            "money_transmitter": False,
            "authority": "FIN-2019-G001-Sec4.2.1"
        }
    raise ValueError("Invalid wallet key custody configuration.")

def deploy_wallet_custody_flag(ssm_client=None, param_name="/fincen/cvc/c07_hosted_unhosted"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="HOSTED_VS_UNHOSTED_CUSTODY_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c07_hosted_unhosted"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_wallet_custody_model(True, True, False))
