# Topic: FinCEN SAR Part IV Filing Institution (Items 71-91) & Law Enforcement Contact (Items 92-98) Guard
# Keywords/Synonyms: Part IV Filing Institution, Items 71-91, Items 92-98 Law Enforcement Contact
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartIVFilerContactAudit",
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

def validate_part4_filer_and_le_contact(filer_name, filer_tin, contact_office, le_notified=False, le_agency=None, le_date=None):
    if not filer_name.strip() or not filer_tin.strip() or not contact_office.strip():
        raise ValueError("Items 71-97 Violation: Filing institution name, TIN, and designated contact office are required.")
    if le_notified and (not le_agency or not le_date):
        raise ValueError("Items 92-95 Violation: Law enforcement agency name and contact date are mandatory when notified.")
    return {
        "filer": filer_name.strip(),
        "contact_office": contact_office.strip(),
        "le_escalated": le_notified,
        "le_agency": le_agency or "NONE"
    }

def deploy_part4_guard(ssm_client=None, param_name="/fincen/sar/part4_filer_le_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="ITEMS_71_98_VERIFIED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part4_filer_le_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_part4_filer_and_le_contact("First National Bank", "12-3456789", "BSA Compliance Office", True, "FBI", "2026-11-20"))
