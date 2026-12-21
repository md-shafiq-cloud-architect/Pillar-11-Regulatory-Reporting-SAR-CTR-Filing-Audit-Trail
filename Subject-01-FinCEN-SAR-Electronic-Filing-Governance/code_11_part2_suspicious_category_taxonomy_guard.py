# Topic: FinCEN SAR Part II Items 29-42 Suspicious Activity Taxonomy & Instrument Guard
# Keywords/Synonyms: Items 29-38 Activity Categories, Structuring, TBML, STOLI, Items 39-42 Product Instrument
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [2]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
VALID_ITEMS_29_38 = {
    "ITEM29_STRUCTURING", "ITEM30_TERRORIST_FINANCING", "ITEM31_FRAUD",
    "ITEM32_CASINOS", "ITEM33_MONEY_LAUNDERING", "ITEM34_ID_DOCUMENTATION",
    "ITEM35_OTHER_SUSPICIOUS", "ITEM36_INSURANCE", "ITEM37_SECURITIES_FUTURES",
    "ITEM38_MORTGAGE_FRAUD"
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartIITaxonomyParam",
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

def validate_part2_activity_taxonomy(categories, product_type, payment_mechanism, instrument_or_commodity=None):
    if not categories or not set(categories).issubset(VALID_ITEMS_29_38):
        raise ValueError("Items 29-38 Violation: At least one valid FinCEN activity category is required.")
    if not product_type or not payment_mechanism:
        raise ValueError("Items 39-40 Violation: Product type and payment mechanism must be specified.")
    return {
        "categories": sorted(list(set(categories))),
        "item39_product": product_type,
        "item40_payment": payment_mechanism,
        "items41_42_detail": instrument_or_commodity or "NONE_APPLICABLE"
    }

def register_taxonomy_guard(ssm_client=None, param_name="/fincen/sar/part2_taxonomy_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="ITEMS_29_42_VALIDATED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part2_taxonomy_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_part2_activity_taxonomy(["ITEM31_FRAUD", "ITEM33_MONEY_LAUNDERING"], "DEBIT_CARD", "FUNDS_TRANSFER"))
