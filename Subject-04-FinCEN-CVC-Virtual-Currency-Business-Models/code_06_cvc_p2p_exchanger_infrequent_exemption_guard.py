# Topic: Natural Person P2P CVC Exchanger Commercial Activity vs Infrequent Exemption Guard
# Keywords/Synonyms: P2P Exchanger, Section 4.1 FIN-2019-G001, 31 CFR 1010.100ff8iii, LocalBitcoins P2P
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
            "Sid": "CVCP2PExchangerParam",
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

def evaluate_p2p_exchanger_status(for_profit_markup, advertises_publicly, infrequent_personal_only):
    if infrequent_personal_only and not for_profit_markup and not advertises_publicly:
        return {"msb_required": False, "exemption": "31-CFR-1010.100ff8iii"}
    if for_profit_markup or advertises_publicly:
        return {"msb_required": True, "classification": "P2P_MONEY_TRANSMITTER", "section": "4.1"}
    raise ValueError("P2P Exchanger evaluation requires explicit profit or frequency flags.")

def deploy_p2p_exchanger_flag(ssm_client=None, param_name="/fincen/cvc/c06_p2p_exchanger"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="P2P_COMMERCIAL_VS_INFREQUENT", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c06_p2p_exchanger"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_p2p_exchanger_status(True, True, False))
