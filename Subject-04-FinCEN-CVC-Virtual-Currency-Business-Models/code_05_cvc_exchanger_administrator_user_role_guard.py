# Topic: FinCEN 2013 VC Guidance (FIN-2013-G001) Exchanger, Administrator vs User Role Guard
# Keywords/Synonyms: FIN-2013-G001, CVC Exchanger, CVC Administrator, Foreign-Located MSB 31 CFR 1010.100ff
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [1, 2]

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
            "Sid": "CVCRoleTaxonomyParam",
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

def evaluate_cvc_participant_role(role, operates_in_us, registered_as_msb):
    r = str(role).strip().upper()
    if r == "USER":
        return {"role": "USER", "msb_required": False, "authority": "FIN-2013-G001"}
    if r in {"EXCHANGER", "ADMINISTRATOR"}:
        if operates_in_us and not registered_as_msb:
            raise ValueError(f"FIN-2013-G001 Violation: US-serving CVC {r} must register as an MSB.")
        return {"role": r, "msb_required": operates_in_us, "foreign_msb_covered": True}
    raise ValueError("Invalid CVC participant role: Must be USER, EXCHANGER, or ADMINISTRATOR.")

def deploy_cvc_role_flag(ssm_client=None, param_name="/fincen/cvc/c05_exchanger_admin"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="EXCHANGER_ADMIN_USER_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c05_exchanger_admin"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_cvc_participant_role("EXCHANGER", True, True))
