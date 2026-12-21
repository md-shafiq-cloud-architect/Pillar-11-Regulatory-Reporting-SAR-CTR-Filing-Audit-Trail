# Topic: CVC Kiosk (Crypto ATM) MSB Classification & FIN-2025-NTC1 Scam Prevention Guard
# Keywords/Synonyms: CVC Kiosk, Crypto ATM, FIN-2007-G006 Inapplicable, FIN-2025-NTC1, Wallet Address SAR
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
            "Sid": "CVCKioskGuardParam",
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

def validate_cvc_kiosk_transaction(claims_bank_atm_exemption, elder_scam_redflag, wallet_address_captured):
    if claims_bank_atm_exemption:
        raise ValueError("FIN-2019-G001 Sec 4.3 Violation: FIN-2007-G006 bank ATM exemption never applies to CVC kiosks.")
    if elder_scam_redflag and not wallet_address_captured:
        raise ValueError("FIN-2025-NTC1 Violation: Suspected kiosk scam SAR must capture destination wallet address.")
    return {"msb_status": "CVC_KIOSK_MONEY_TRANSMITTER", "fin2025_ntc1_compliant": True}

def deploy_kiosk_guard_flag(ssm_client=None, param_name="/fincen/cvc/c09_kiosk_fin2025_ntc1"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CVC_KIOSK_FIN2025_NTC1_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c09_kiosk_fin2025_ntc1"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_cvc_kiosk_transaction(False, True, True))
