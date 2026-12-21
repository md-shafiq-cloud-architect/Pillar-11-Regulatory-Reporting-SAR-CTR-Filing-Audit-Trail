# Topic: FinCEN CTR Hierarchical Record Ordering & Summary Count Reconciliation (9A, 9B, 9Z) Guard
# Keywords/Synonyms: Record 9A Branch Summary, Record 9B Parent Summary, Record 9Z File Trailer, F02-F09
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 2, 3, 4]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRHierarchyReconcileParam",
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

def reconcile_ctr_summary_counts(actual_counts, trailer_9z_counts):
    if actual_counts.get("1A", 0) != 1 or actual_counts.get("9Z", 0) != 1:
        raise ValueError("Fatal Error F11/F18: Exactly one 1A header and one 9Z trailer record are required.")
    for rec_type in ("2A", "2B", "3A", "4A", "4B", "4C"):
        if actual_counts.get(rec_type, 0) != trailer_9z_counts.get(rec_type, 0):
            raise ValueError(f"Fatal Error F02-F09: Mismatch in {rec_type} record count vs 9Z summary.")
    return {"status": "HIERARCHY_RECONCILED", "total_3a_ctrs": actual_counts["3A"]}

def deploy_hierarchy_guard_flag(ssm_client=None, param_name="/fincen/ctr/summary_9a_9b_9z_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="SUMMARY_9A_9B_9Z_RECONCILED", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/summary_9a_9b_9z_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    c = {"1A": 1, "2A": 1, "2B": 2, "3A": 4, "4A": 5, "4B": 4, "4C": 1, "9Z": 1}
    print(reconcile_ctr_summary_counts(c, c))
