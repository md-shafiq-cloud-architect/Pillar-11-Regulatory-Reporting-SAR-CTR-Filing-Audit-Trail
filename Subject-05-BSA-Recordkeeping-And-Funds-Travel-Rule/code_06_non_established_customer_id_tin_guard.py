# Topic: Non-Established Customer In-Person Photo ID & TIN Verification Guard (31 CFR 1010.410(e)(2)-(3))
# Keywords/Synonyms: Established Customer, Non-Customer ID Verification, Passport Driver License TIN, 31 CFR 1010.410e2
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
    "regulation": "31-CFR-1010.410e2-3",
    "retention_years": 5,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NonCustomerIDVerificationParam",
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

def verify_non_established_party(is_established_customer, placed_in_person, photo_id_verified, tin_recorded):
    if is_established_customer:
        return {"verification_mode": "ESTABLISHED_CUSTOMER_ON_FILE", "compliant": True}
    if placed_in_person and (not photo_id_verified or not tin_recorded):
        raise ValueError("31 CFR 1010.410(e)(2)-(3) Violation: In-person non-customer requires photo ID and TIN.")
    if not placed_in_person and not tin_recorded:
        raise ValueError("31 CFR 1010.410(e)(2)-(3) Violation: Non-customer TIN/alien ID record mandatory.")
    return {"verification_mode": "NON_CUSTOMER_VERIFIED", "compliant": True}

def deploy_noncustomer_id_flag(ssm_client=None, param_name="/fincen/bsa60/c06_noncustomer_id"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="NON_ESTABLISHED_ID_TIN_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c06_noncustomer_id"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(verify_non_established_party(False, True, True, True))
