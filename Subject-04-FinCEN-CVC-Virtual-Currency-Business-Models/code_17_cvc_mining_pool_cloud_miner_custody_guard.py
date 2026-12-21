# Topic: Mining Pools & Cloud Miners Reward Distribution vs Hosted Wallet Guard (Section 5.4)
# Keywords/Synonyms: Mining Pools, Cloud Miners, Section 5.4 FIN-2019-G001, FIN-2014-R001, Block Reward
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [3]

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
            "Sid": "CVCMiningPoolParam",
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

def evaluate_mining_pool_operations(distributes_mined_rewards_only, offers_hosted_wallet_custody, registered_msb):
    if offers_hosted_wallet_custody and not registered_msb:
        raise ValueError("FIN-2019-G001 Sec 5.4 Violation: Mining pool offering hosted wallets must register as MSB.")
    if distributes_mined_rewards_only and not offers_hosted_wallet_custody:
        return {"money_transmitter": False, "authority": "FIN-2014-R001-Sec5.4"}
    return {"money_transmitter": True, "msb_compliant": True}

def deploy_mining_pool_flag(ssm_client=None, param_name="/fincen/cvc/c17_mining_pool"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="MINING_POOL_NO_CUSTODY_EXEMPT", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c17_mining_pool"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_mining_pool_operations(True, False, False))
