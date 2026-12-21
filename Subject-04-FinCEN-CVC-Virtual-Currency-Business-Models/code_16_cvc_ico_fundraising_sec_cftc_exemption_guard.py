# Topic: Initial Coin Offerings (ICO) Administrator Liability vs SEC/CFTC Exemption Guard (Section 5.2)
# Keywords/Synonyms: Initial Coin Offerings ICO, Section 5.2 FIN-2019-G001, Administrator, SEC CFTC Exemption
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [3]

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
            "Sid": "CVCICOGovernanceParam",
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

def evaluate_ico_regulatory_regime(sec_or_cftc_regulated, sells_new_cvc_as_admin, registered_msb):
    if sec_or_cftc_regulated:
        return {"msb_exempt": True, "regime": "SEC_OR_CFTC_BSA_FRAMEWORK", "section": "5.2.1"}
    if sells_new_cvc_as_admin and not registered_msb:
        raise ValueError("FIN-2019-G001 Sec 5.2 Violation: Unregulated ICO token issuer acts as CVC Administrator.")
    return {"msb_exempt": False, "role": "CVC_ADMINISTRATOR"}

def deploy_ico_guard_flag(ssm_client=None, param_name="/fincen/cvc/c16_ico_governance"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="ICO_ADMIN_VS_SEC_CFTC_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c16_ico_governance"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_ico_regulatory_regime(True, False, False))
