# Topic: FinCEN SAR 30/60-Day Deadline & Terrorist Financing Hotline Escalation Guard
# Keywords/Synonyms: 31 CFR 1020.320, 30 Day Deadline, 60 Day Extension, FinCEN Hotline, 1-866-556-3974
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1]

from datetime import datetime, timezone
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
FINCEN_HOTLINE = "1-866-556-3974"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SARTimelineEventBridgeGuard",
            "Effect": "Allow",
            "Action": ["events:PutRule", "events:DeleteRule", "events:ListRules"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    if client.get_caller_identity().get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def evaluate_sar_deadline(detection_iso, filing_iso, suspect_identified=True, terrorist_financing=False):
    detected = datetime.fromisoformat(detection_iso).replace(tzinfo=timezone.utc)
    filed = datetime.fromisoformat(filing_iso).replace(tzinfo=timezone.utc)
    elapsed_days = (filed - detected).days
    if elapsed_days < 0:
        raise ValueError("Filing date cannot precede initial detection date.")
    max_days = 30 if suspect_identified else 60
    if elapsed_days > max_days:
        raise ValueError(f"SLA Breach: {elapsed_days} days exceeds {max_days}-day FinCEN filing limit.")
    escalation = FINCEN_HOTLINE if terrorist_financing else "STANDARD_BSA_EFILING"
    return {"elapsed_days": elapsed_days, "max_days": max_days, "escalation": escalation}

def deploy_deadline_monitor(events_client=None, rule_name="fincen-sar-30-60-sla"):
    verify_account_lock()
    events = events_client or boto3.client("events", region_name="us-east-1")
    try:
        paginator = events.get_paginator("list_rules")
        names = [r["Name"] for page in paginator.paginate() for r in page.get("Rules", [])]
        if rule_name not in names:
            events.put_rule(Name=rule_name, ScheduleExpression="rate(1 day)", State="ENABLED")
        return {"rule": rule_name, "hotline": FINCEN_HOTLINE}
    except ClientError as exc:
        raise RuntimeError(f"EventBridge error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(events_client=None, rule_name="fincen-sar-30-60-sla"):
    events = events_client or boto3.client("events", region_name="us-east-1")
    try:
        events.delete_rule(Name=rule_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return True

if __name__ == "__main__":
    print(evaluate_sar_deadline("2026-11-01", "2026-11-25", True, True))
