# Topic: FinCEN SAR Part V Narrative Completeness, Disclaimer Ban & Cover-Up Evidence Guard
# Keywords/Synonyms: Part V Narrative, Legal Disclaimer Ban, Detection Method Ban, Cover-Up Foreign Passport
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
BANNED_NARRATIVE_PHRASES = ("LEGAL DISCLAIMER", "INTERNAL DETECTION RULE", "PROPRIETARY ALGORITHM")
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartVNarrativeGuardParam",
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

def validate_part5_narrative(narrative_text, foreign_national=False, has_passport_info=False):
    clean = narrative_text.strip()
    if len(clean) < 50:
        raise ValueError("Part V Violation: Narrative must clearly explain who, what, when, where, why, and how.")
    upper_text = clean.upper()
    for phrase in BANNED_NARRATIVE_PHRASES:
        if phrase in upper_text:
            raise ValueError(f"Part V Violation: Prohibited '{phrase}' detected in narrative.")
    if foreign_national and not has_passport_info:
        raise ValueError("Part V Rule: Foreign national passport/visa details must be documented in narrative.")
    return {"status": "VALID_NARRATIVE", "char_count": len(clean)}

def deploy_narrative_policy(ssm_client=None, param_name="/fincen/sar/part5_narrative_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="NO_DISCLAIMERS_ENGLISH_ONLY", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part5_narrative_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    sample = "Subject structured $48,500 across six branches using a foreign passport and attempted to conceal beneficiary records."
    print(validate_part5_narrative(sample, foreign_national=True, has_passport_info=True))
