# Topic: FinCEN SAR Part I Subject vs Victim Exclusion & Unknown Suspect Box 2b Guard
# Keywords/Synonyms: Part I Subject Information, Item 2a Entity, Item 2b Unknown Suspect, Victim Exclusion
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1, 2]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PartISubjectRegistryGuard",
            "Effect": "Allow",
            "Action": ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:ListTables"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_part1_subject_record(party_role, all_critical_info_unknown=False, part1_count=1, is_entity=False):
    if party_role.upper() == "VICTIM":
        raise ValueError("Part I Violation: Never enter victim details in Part I Subject Information.")
    if all_critical_info_unknown and part1_count != 1:
        raise ValueError("Part I Rule: When all subjects are unknown, file exactly one Part I with Box 2b checked.")
    return {
        "item_2a_entity": is_entity,
        "item_2b_all_unknown": all_critical_info_unknown,
        "part1_count": part1_count
    }

def provision_subject_registry(ddb_client=None, table_name="fincen-sar-part1-subjects"):
    verify_account_lock()
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    try:
        paginator = ddb.get_paginator("list_tables")
        tables = [t for page in paginator.paginate() for t in page.get("TableNames", [])]
        if table_name not in tables:
            ddb.create_table(
                TableName=table_name,
                KeySchema=[{"AttributeName": "subject_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "subject_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST"
            )
        return {"table_name": table_name, "status": "READY"}
    except ClientError as exc:
        raise RuntimeError(f"DynamoDB create failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ddb_client=None, table_name="fincen-sar-part1-subjects"):
    ddb = ddb_client or boto3.client("dynamodb", region_name="us-east-1")
    try:
        ddb.delete_table(TableName=table_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return True

if __name__ == "__main__":
    print(validate_part1_subject_record("SUSPECT", all_critical_info_unknown=True, part1_count=1))
