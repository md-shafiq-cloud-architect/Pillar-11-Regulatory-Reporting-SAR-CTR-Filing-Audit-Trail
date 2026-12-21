# Topic: BSA Over-$10,000 Cross-Border Remittance Instruction & Cancelled Request Guard (31 CFR 1010.410(b)-(c))
# Keywords/Synonyms: 31 CFR 1010.410b, 31 CFR 1010.410c, Cross-Border Transfer >10000, Cancelled Instruction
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
    "regulation": "31-CFR-1010.410b-c",
    "retention_years": 5,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "BSACrossBorderInstructionParam",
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

def retain_crossborder_instruction(amount_usd, is_cross_border, was_cancelled, instruction_archived):
    if amount_usd > 10000.0 and is_cross_border and not instruction_archived:
        raise ValueError("31 CFR 1010.410(b)-(c) Violation: Cross-border instruction >$10k must be retained even if cancelled.")
    return {
        "retained": instruction_archived,
        "cancelled_still_retained": was_cancelled,
        "authority": "31-CFR-1010.410b-c"
    }

def deploy_crossborder_flag(ssm_client=None, param_name="/fincen/bsa60/c02_crossborder_10k"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="CROSSBORDER_10K_EVEN_CANCELLED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/bsa60/c02_crossborder_10k"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(retain_crossborder_instruction(18500.0, True, True, True))
