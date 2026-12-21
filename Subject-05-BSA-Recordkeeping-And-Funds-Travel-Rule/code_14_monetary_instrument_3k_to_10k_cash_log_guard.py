# Topic: Cash Purchases ($3,000–$10,000) of Bank Checks, Cashier's Checks & Money Orders Guard (31 CFR 1010.415)
# Keywords/Synonyms: 31 CFR 1010.415, Monetary Instrument Log, Cashiers Check Money Order Travelers Check 3k-10k
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-05-BSA-Recordkeeping-Travel-Rule
# Linked Notes: Subject-05 (Note 60) -> Notes [1]

COMPLIANCE_FRAMEWORK = "31-CFR-Chapter-X-Subpart-D-BSA"
AUDIT_ENVELOPE = {
    "retention_years": 5,
    "statutory_threshold_usd": 3000.0,
    "zero_trust_account_lock": True
}

def get_audit_envelope():
    return dict(AUDIT_ENVELOPE)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFAULT_REGION = "us-east-1"
INSTRUMENTS = {"BANK_CHECK", "BANK_DRAFT", "CASHIERS_CHECK", "MONEY_ORDER", "TRAVELERS_CHECK"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "MonetaryInstrumentLogParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=DEFAULT_REGION)
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_monetary_instrument_sale(instrument_type, cash_usd, purchaser_id_verified, serial_number_logged):
    inst = str(instrument_type).strip().upper()
    if inst not in INSTRUMENTS:
        raise ValueError("Invalid monetary instrument type for 31 CFR 1010.415.")
    if 3000.0 <= cash_usd <= 10000.0 and (not purchaser_id_verified or not serial_number_logged):
        raise ValueError("31 CFR 1010.415 Violation: Cash purchase $3,000-$10,000 requires ID and serial log.")
    return {"instrument": inst, "cash_usd": cash_usd, "mil_logged": 3000.0 <= cash_usd <= 10000.0}

def deploy_mil_guard_flag(ssm_client=None, param_name="/fincen/bsa60/c14_monetary_instrument"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="MIL_3K_TO_10K_CASH_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c14_monetary_instrument"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_monetary_instrument_sale("CASHIERS_CHECK", 5500.0, True, True))
