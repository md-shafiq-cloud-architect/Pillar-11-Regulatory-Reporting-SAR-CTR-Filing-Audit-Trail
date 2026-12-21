# Topic: Intermediary & Recipient Financial Institution $3,000+ Transmittal Order Copy Guard (31 CFR 1010.410(e)(1)(ii)-(iii))
# Keywords/Synonyms: Intermediary Institution, Recipient Institution, Transmittal Order Copy, 31 CFR 1010.410e1ii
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
    "regulation": "31-CFR-1010.410e1ii-iii",
    "retention_years": 5,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "IntermediaryRecipientOrderParam",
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

def validate_downstream_order_retention(institution_role, amount_usd, original_order_copied, microform_or_electronic):
    role = str(institution_role).strip().upper()
    if role not in {"INTERMEDIARY", "RECIPIENT"}:
        raise ValueError("Institution role must be INTERMEDIARY or RECIPIENT.")
    if amount_usd >= 3000.0 and (not original_order_copied or not microform_or_electronic):
        raise ValueError(f"31 CFR 1010.410(e)(1) Violation: {role} must retain copy of transmittal order >=$3,000.")
    return {"role": role, "order_retained": True, "retention_years": 5}

def deploy_downstream_order_flag(ssm_client=None, param_name="/fincen/bsa60/c05_intermediary_recipient"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="INTERMEDIARY_RECIPIENT_ORDER_COPY", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c05_intermediary_recipient"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_downstream_order_retention("INTERMEDIARY", 5000.0, True, True))
