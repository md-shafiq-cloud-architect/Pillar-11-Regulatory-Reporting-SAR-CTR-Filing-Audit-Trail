# Topic: FinCEN CTR Foreign Currency Unconverted Whole-Unit & ISO Country Guard (Items 26 & 28)
# Keywords/Synonyms: Record 3B Foreign Cash In, Record 3C Foreign Cash Out, Unconverted Foreign Currency
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 3, 6]

import math
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRForeignCurrencyParam",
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

def validate_foreign_currency_record(raw_foreign_amount, country_code, is_converted_to_usd=False, record_count=1):
    if is_converted_to_usd:
        raise ValueError("Items 26 & 28 Violation: Report native foreign currency units, never USD-converted figures.")
    if not re.fullmatch(r"[A-Z]{2}", country_code.upper()) or country_code.upper() == "US":
        raise ValueError("Items 26 & 28 Violation: Valid non-US 2-letter ISO country code is required.")
    if record_count > 99:
        raise ValueError("Records 3B/3C Limit Violation: Maximum 99 foreign currency records per transaction.")
    return {"rounded_native_units": int(math.ceil(round(raw_foreign_amount, 4))), "country": country_code.upper()}

def deploy_fx_guard_flag(ssm_client=None, param_name="/fincen/ctr/fx_unconverted_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="NATIVE_FX_WHOLE_UNITS_MAX99", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/fx_unconverted_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_foreign_currency_record(21527.25, "DE", False, 1))
