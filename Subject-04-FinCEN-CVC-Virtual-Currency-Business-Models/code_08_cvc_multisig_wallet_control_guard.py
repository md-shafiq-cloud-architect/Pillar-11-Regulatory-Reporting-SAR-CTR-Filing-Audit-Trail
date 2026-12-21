# Topic: Multiple-Signature (Multi-Sig) CVC Wallet Total-Control vs Co-Signer Exemption Guard
# Keywords/Synonyms: Multi-Signature Wallet, Co-Signer Key Validation, Section 4.2.2 FIN-2019-G001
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
            "Sid": "CVCMultisigGuardParam",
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

def evaluate_multisig_provider_role(provider_holds_majority_keys, unilateral_spend_power, only_validates_user_tx):
    if provider_holds_majority_keys or unilateral_spend_power:
        return {"money_transmitter": True, "reason": "TOTAL_INDEPENDENT_VALUE_CONTROL"}
    if only_validates_user_tx and not unilateral_spend_power:
        return {"money_transmitter": False, "reason": "CO_SIGNER_VALIDATION_EXEMPT_SEC_4.2.2"}
    raise ValueError("Multi-sig control flags are contradictory.")

def deploy_multisig_guard_flag(ssm_client=None, param_name="/fincen/cvc/c08_multisig_control"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="MULTISIG_COSIGNER_VS_CONTROL", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c08_multisig_control"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_multisig_provider_role(False, False, True))
