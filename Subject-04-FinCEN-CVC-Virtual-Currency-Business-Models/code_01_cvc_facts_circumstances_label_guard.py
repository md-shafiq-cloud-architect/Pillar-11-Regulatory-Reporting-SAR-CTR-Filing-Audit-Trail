# Topic: FinCEN FIN-2019-G001 Facts-and-Circumstances CVC Money Transmitter Classification Guard
# Keywords/Synonyms: FIN-2019-G001, Convertible Virtual Currency, Facts and Circumstances, 31 CFR 1010.100ff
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
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CVCClassificationGuardParam",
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

def classify_cvc_business_activity(accepts_and_transmits_value, only_sells_software, is_exempt_regulator):
    if is_exempt_regulator:
        return {"msb_status": "EXEMPT_BANK_SEC_CFTC", "authority": "31-CFR-1010.100ff8"}
    if only_sells_software and not accepts_and_transmits_value:
        return {"msb_status": "NON_MSB_SOFTWARE_VENDOR", "authority": "FIN-2019-G001-Sec1.1"}
    if accepts_and_transmits_value:
        return {"msb_status": "MONEY_TRANSMITTER_REQUIRED", "authority": "31-CFR-1010.100ff5"}
    raise ValueError("Ambiguous CVC model: Facts and circumstances require administrative ruling review.")

def deploy_cvc_classification_flag(ssm_client=None, param_name="/fincen/cvc/c01_facts_circumstances"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="FACTS_CIRCUMSTANCES_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c01_facts_circumstances"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(classify_cvc_business_activity(True, False, False))
