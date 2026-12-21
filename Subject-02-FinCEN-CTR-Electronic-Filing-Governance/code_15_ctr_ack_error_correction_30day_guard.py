# Topic: FinCEN CTR Acknowledgement Error Triage (Fatal, E01/E02, Primary *) & 30-Day Correction Guard
# Keywords/Synonyms: Attachment A Error Codes, E01 E02, Primary Star Errors, 30 Day Correction, FilingTypeCode B
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [3, 4]

import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRAckTriageQueueGuard",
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

def triage_ctr_acknowledgement(ack_status, error_codes, days_since_ack=0, prior_bsa_id=None):
    if ack_status == "REJECTED_FATAL" or any(c.startswith("F") for c in error_codes):
        return {"action": "RESUBMIT_AS_INITIAL_TYPE_A", "within_original_15d_sla": True}
    primary_errors = [c for c in error_codes if c.endswith("*")]
    if primary_errors:
        if days_since_ack > 30:
            raise ValueError("Attachment B Breach: Primary (*) errors must be corrected within 30 days of ack.")
        if not prior_bsa_id or not re.fullmatch(r"\d{14}", str(prior_bsa_id)):
            raise ValueError("Error C303* Violation: Valid 14-digit Prior BSA ID required for FilingTypeCode 'B'.")
        return {"action": "SUBMIT_AMENDMENT_TYPE_B", "prior_bsa_id": prior_bsa_id}
    return {"action": "NO_RESUBMISSION_REQUIRED_SECONDARY_ONLY"}

def provision_ack_triage_queue(sqs_client=None, queue_name="fincen-ctr-ack-triage-queue"):
    verify_account_lock()
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    try:
        paginator = sqs.get_paginator("list_queues")
        urls = [u for page in paginator.paginate(QueueNamePrefix=queue_name) for u in page.get("QueueUrls", [])]
        if urls:
            return {"queue_url": urls[0]}
        return {"queue_url": sqs.create_queue(QueueName=queue_name)["QueueUrl"]}
    except ClientError as exc:
        raise RuntimeError(f"SQS failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(sqs_client=None, queue_name="fincen-ctr-ack-triage-queue"):
    sqs = sqs_client or boto3.client("sqs", region_name="us-east-1")
    try:
        url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
    return True

if __name__ == "__main__":
    print(triage_ctr_acknowledgement("ACCEPTED_WITH_WARNINGS", ["C414*"], 12, "31000098765432"))
