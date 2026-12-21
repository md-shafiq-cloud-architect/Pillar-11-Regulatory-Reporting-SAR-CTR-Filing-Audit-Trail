# Topic: FinCEN 31 CFR 1010.100(ff)(5)(ii)(A)-(F) Six Money Transmission Exemptions Guard
# Keywords/Synonyms: 31 CFR 1010.100ff5ii, FIN-2014-R010, Payment Processor Exemption, Integral Sale
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [1]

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
VALID_EXEMPTIONS = {
    "A_NETWORK_PROVIDER",
    "B_PAYMENT_PROCESSOR_BSA_CLEARING",
    "C_CLEARANCE_SETTLEMENT_SYSTEM",
    "D_ARMORED_CAR_PHYSICAL",
    "E_PREPAID_ACCESS_PROVIDER",
    "F_INTEGRAL_GOODS_SERVICES_SALE"
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CVCExemptionGuardParam",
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

def validate_transmission_exemption(exemption_code, clears_through_bsa_bank=True):
    code = str(exemption_code).strip().upper()
    if code not in VALID_EXEMPTIONS:
        raise ValueError("31 CFR 1010.100(ff)(5)(ii) Violation: Invalid money transmission exemption claim.")
    if code == "B_PAYMENT_PROCESSOR_BSA_CLEARING" and not clears_through_bsa_bank:
        raise ValueError("FIN-2014-R012 Violation: CVC processor clearing outside BSA banks loses exemption.")
    return {"exempt": True, "exemption_category": code}

def deploy_exemption_guard_flag(ssm_client=None, param_name="/fincen/cvc/c02_six_exemptions"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="SIX_EXEMPTIONS_A_TO_F_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c02_six_exemptions"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_transmission_exemption("F_INTEGRAL_GOODS_SERVICES_SALE", True))
