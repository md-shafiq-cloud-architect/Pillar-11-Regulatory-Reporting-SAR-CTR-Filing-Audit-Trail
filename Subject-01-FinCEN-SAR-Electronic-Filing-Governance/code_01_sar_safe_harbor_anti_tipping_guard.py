# Topic: FinCEN SAR Safe Harbor & Anti-Tipping-Off Confidentiality Guard
# Keywords/Synonyms: 31 USC 5318g, Safe Harbor, Tipping Off, FIN-2010-G006, SAR Confidentiality
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "EnforceSARConfidentialityAndKMS",
            "Effect": "Allow",
            "Action": ["kms:Encrypt", "kms:Decrypt", "ssm:PutParameter", "ssm:DeleteParameter"],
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

def enforce_anti_tipping_policy(recipient_role, is_affiliated_entity=False, contains_sar_flag=True):
    allowed_roles = {"BSA_OFFICER", "COMPLIANCE_AUDITOR", "FEDERAL_REGULATOR"}
    if not contains_sar_flag:
        return {"status": "ALLOWED", "authority": "31-USC-5318g3-SafeHarbor"}
    if recipient_role in allowed_roles:
        return {"status": "ALLOWED", "authority": "31-USC-5318g3-SafeHarbor"}
    if is_affiliated_entity and recipient_role == "AFFILIATE_BSA_DESK":
        return {"status": "ALLOWED_AFFILIATE", "authority": "FIN-2010-G006"}
    raise ValueError("31 U.S.C. 5318(g)(2) Violation: Tipping off subject or unauthorized disclosure blocked.")

def provision_sar_lock_marker(ssm_client=None, key_name="/fincen/sar/anti_tipping_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if key_name not in existing:
            ssm.put_parameter(Name=key_name, Value="STRICT_31_USC_5318G2", Type="String", Overwrite=True)
        return {"parameter": key_name, "safe_harbor": "31-USC-5318g3"}
    except ClientError as exc:
        raise RuntimeError(f"SSM lock provisioning failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, key_name="/fincen/sar/anti_tipping_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=key_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(enforce_anti_tipping_policy("BSA_OFFICER"))
