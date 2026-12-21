# Topic: FinCEN Dual CTR + SAR Filing & October 2025 Structuring Evidence Guard
# Keywords/Synonyms: Dual CTR SAR, 10000 Cash Threshold, Structuring Evidence, October 2025 SAR FAQs
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DualFilingQueueGuard",
            "Effect": "Allow",
            "Action": ["sqs:CreateQueue", "sqs:DeleteQueue", "sqs:ListQueues"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def evaluate_ctr_and_sar_triggers(cash_amount_usd, is_suspicious=False, structuring_intent=False):
    if cash_amount_usd < 0:
        raise ValueError("Cash amount cannot be negative.")
    file_ctr = cash_amount_usd > 10000.0
    if file_ctr and is_suspicious:
        return {"file_ctr": True, "file_sar": True, "mode": "DUAL_CTR_AND_SAR_SECTION_7"}
    if not file_ctr and is_suspicious and not structuring_intent and 9000.0 <= cash_amount_usd <= 10000.0:
        raise ValueError("Oct 2025 SAR FAQ: Near-10k transaction without structuring suspicion does not warrant SAR.")
    return {"file_ctr": file_ctr, "file_sar": is_suspicious, "no_sar_doc_required": not is_suspicious}

def provision_dual_filing_queue(sqs_client=None, queue_name="fincen-dual-ctr-sar-queue"):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    try:
        paginator = sqs.get_paginator("list_queues")
        urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
        if urls:
            return {"queue_url": urls[0]}
        resp = sqs.create_queue(QueueName=queue_name)
        return {"queue_url": resp["QueueUrl"]}
    except ClientError as exc:
        raise RuntimeError(f"SQS create failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sqs_client=None, queue_name="fincen-dual-ctr-sar-queue"):
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    try:
        url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_ctr_and_sar_triggers(12500.0, is_suspicious=True))
