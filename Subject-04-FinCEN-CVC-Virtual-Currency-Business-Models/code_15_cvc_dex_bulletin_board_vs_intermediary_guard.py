# Topic: CVC Trading Platforms & Decentralized Exchanges (DEX) Forum vs Intermediary Guard (Section 5.1)
# Keywords/Synonyms: Decentralized Exchanges DEX, CVC Trading Platforms, Section 5.1, FIN-2014-R011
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
            "Sid": "CVCDEXGovernanceParam",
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

def evaluate_dex_settlement_model(forum_only_peer_settlement, platform_mediates_exchange, registered_msb):
    if forum_only_peer_settlement and not platform_mediates_exchange:
        return {"money_transmitter": False, "exemption": "31-CFR-1010.100ff5iiA"}
    if platform_mediates_exchange and not registered_msb:
        raise ValueError("FIN-2014-R011 / Sec 5.1 Violation: Intermediary CVC exchange must register as MSB.")
    return {"money_transmitter": True, "msb_compliant": True}

def deploy_dex_guard_flag(ssm_client=None, param_name="/fincen/cvc/c15_dex_settlement"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="DEX_FORUM_VS_INTERMEDIARY_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c15_dex_settlement"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_dex_settlement_model(True, False, False))
