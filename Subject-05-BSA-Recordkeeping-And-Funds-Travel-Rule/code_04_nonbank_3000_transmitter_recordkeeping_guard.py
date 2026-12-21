# Topic: Nonbank Financial Institution $3,000+ Transmittal Recordkeeping Guard (31 CFR 1010.410(e)(1)(i))
# Keywords/Synonyms: 31 CFR 1010.410e, Nonbank Transmittal of Funds, Transmitter Recordkeeping, 3000 Threshold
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
REQUIRED_FIELDS = {"transmitter_name", "transmitter_address", "amount_usd", "execution_date", "payment_instructions", "recipient_institution", "recipient_name"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NonbankTransmitterRecordParam",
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

def validate_transmitter_transmittal_record(record_dict):
    amount = float(record_dict.get("amount_usd", 0))
    if amount >= 3000.0:
        missing = [k for k in REQUIRED_FIELDS if not str(record_dict.get(k, "")).strip()]
        if missing:
            raise ValueError(f"31 CFR 1010.410(e)(1)(i) Violation: Missing mandatory fields {sorted(missing)}.")
    return {"amount_usd": amount, "recordkeeping_compliant": True}

def deploy_transmitter_record_flag(ssm_client=None, param_name="/fincen/bsa60/c04_nonbank_transmitter"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="NONBANK_3K_TRANSMITTER_RECORD", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c04_nonbank_transmitter"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    sample = {"transmitter_name": "Ali", "transmitter_address": "NYC", "amount_usd": 3500, "execution_date": "2026-12-21", "payment_instructions": "Wire", "recipient_institution": "Chase", "recipient_name": "Sara"}
    print(validate_transmitter_transmittal_record(sample))
