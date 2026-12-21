# Topic: BSA Funds Transfer Recordkeeping Exceptions Verification Guard (31 CFR 1010.410(e)(6))
# Keywords/Synonyms: 31 CFR 1010.410e6, Bank-to-Bank Exception, Same-Person Broker Transfer, Government Agency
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
EXEMPT_ENTITIES = {"BANK", "BROKER_DEALER", "GOVERNMENT_AGENCY", "MUTUAL_FUND", "FCM", "IB"}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BSAExceptionsAuditParam",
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

def evaluate_recordkeeping_exception(transmitter_type, recipient_type, same_person_own_accounts=False):
    t_up = str(transmitter_type).strip().upper()
    r_up = str(recipient_type).strip().upper()
    if same_person_own_accounts and t_up in EXEMPT_ENTITIES and r_up in EXEMPT_ENTITIES:
        return {"exempt": True, "reason": "SAME_PERSON_INTERNAL_INSTITUTIONAL_TRANSFER"}
    if t_up in EXEMPT_ENTITIES and r_up in EXEMPT_ENTITIES:
        return {"exempt": True, "reason": "31-CFR-1010.410e6-INSTITUTIONAL_EXEMPTION"}
    raise ValueError("31 CFR 1010.410(e)(6) Violation: Retail or non-exempt party does not qualify for exemption.")

def deploy_exceptions_flag(ssm_client=None, param_name="/fincen/bsa60/c09_exceptions_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="INSTITUTIONAL_EXCEPTIONS_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c09_exceptions_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_recordkeeping_exception("BANK", "MUTUAL_FUND", False))
