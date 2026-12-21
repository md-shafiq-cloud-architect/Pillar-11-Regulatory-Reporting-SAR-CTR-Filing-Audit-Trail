# Topic: CVC Money Transmitter 180-Day FinCEN Registration & 4-Pillar AML Program Guard
# Keywords/Synonyms: 31 CFR 1022.380, 180 Day MSB Registration, Four Pillars AML, FIN-2014-A007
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
REQUIRED_PILLARS = {"INTERNAL_CONTROLS", "COMPLIANCE_OFFICER", "EMPLOYEE_TRAINING", "INDEPENDENT_AUDIT"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CVCRegistrationAMLParam",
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

def validate_msb_registration_and_aml(days_since_launch, fincen_registered, active_pillars):
    if days_since_launch > 180 and not fincen_registered:
        raise ValueError("31 CFR 1022.380 Violation: MSB must register with FinCEN within 180 days of launch.")
    missing = REQUIRED_PILLARS - set(active_pillars)
    if missing:
        raise ValueError(f"31 CFR 1022.210 Violation: Missing mandatory AML program pillars {sorted(missing)}.")
    return {"registered": fincen_registered, "pillars_verified": 4, "authority": "FIN-2014-A007"}

def deploy_msb_aml_guard_flag(ssm_client=None, param_name="/fincen/cvc/c03_msb_180d_aml"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="MSB_180D_4PILLARS_ACTIVE", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c03_msb_180d_aml"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_msb_registration_and_aml(90, True, REQUIRED_PILLARS))
