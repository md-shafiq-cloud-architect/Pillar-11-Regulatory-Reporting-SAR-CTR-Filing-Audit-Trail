# Topic: FinCEN CTR Cash-In (4B) & Cash-Out (4C) 40-Char Account Number & 99-Record Cap Guard
# Keywords/Synonyms: Record 4B Account Cash In, Record 4C Account Cash Out, 40 Digit Account, Max 99 Accounts
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [2, 3]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRAccountLinkParam",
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

def validate_ctr_account_records(cash_in_accounts, cash_out_accounts):
    if len(cash_in_accounts) > 99 or len(cash_out_accounts) > 99:
        raise ValueError("Records 4B/4C Violation: Maximum 99 cash-in and 99 cash-out accounts per person.")
    for acct in cash_in_accounts + cash_out_accounts:
        clean = str(acct).strip()
        if not clean or len(clean) > 40:
            raise ValueError(f"Records 4B/4C Violation: Account '{acct}' must be 1 to 40 characters.")
    return {"cash_in_count": len(cash_in_accounts), "cash_out_count": len(cash_out_accounts)}

def deploy_account_cap_flag(ssm_client=None, param_name="/fincen/ctr/account_40char_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="ACCT40_MAX99_4B_4C_ENFORCED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/account_40char_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ctr_account_records(["ACCT-00192837465"], ["ACCT-99887766554"]))
