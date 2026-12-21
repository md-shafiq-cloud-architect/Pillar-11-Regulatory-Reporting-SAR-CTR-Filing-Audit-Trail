# Topic: BSA Over-$10,000 Non-Mortgage Extension of Credit Recordkeeping Guard (31 CFR 1010.410(a))
# Keywords/Synonyms: 31 CFR 1010.410a, Over 10000 Loan, Non-Mortgage Credit, Borrower TIN Purpose Record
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
AUDIT_METADATA = {
    "regulation": "31-CFR-1010.410a",
    "retention_years": 5,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BSACreditRecordkeepingParam",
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

def validate_credit_extension_record(amount_usd, is_real_estate_mortgage, borrower_name, address, loan_purpose):
    if amount_usd <= 0:
        raise ValueError("Extension of credit amount must be positive.")
    if amount_usd > 10000.0 and not is_real_estate_mortgage:
        if not borrower_name.strip() or not address.strip() or not loan_purpose.strip():
            raise ValueError("31 CFR 1010.410(a) Violation: Borrower name, address, and loan purpose mandatory >$10k.")
        return {"record_required": True, "authority": "31-CFR-1010.410a", "retention_years": 5}
    return {"record_required": False, "reason": "MORTGAGE_EXEMPT_OR_UNDER_10K"}

def deploy_credit_record_flag(ssm_client=None, param_name="/fincen/bsa60/c01_credit_10k"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CREDIT_OVER_10K_NON_MORTGAGE", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c01_credit_10k"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_credit_extension_record(25000.0, False, "Karim Traders", "12 Wall St NY", "Working Capital"))
