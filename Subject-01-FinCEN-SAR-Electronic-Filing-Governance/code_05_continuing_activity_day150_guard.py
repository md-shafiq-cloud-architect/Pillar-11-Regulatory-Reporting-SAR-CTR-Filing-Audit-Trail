# Topic: FinCEN Continuing Activity Report & October 2025 Risk-Based Review Guard
# Keywords/Synonyms: Continuing SAR, Day 150 Timeline, October 2025 SAR FAQs, Cumulative Amount Item 28
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [1, 2]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ContinuingSARSchedulerGuard",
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

def validate_continuing_sar_cycle(days_since_initial_detection, item26_period_usd, item28_cumulative_usd):
    if days_since_initial_detection > 150:
        raise ValueError("Oct 2025 FAQ Optional Timeline Exceeded: Continuing SAR window is max 150 days.")
    if item28_cumulative_usd < item26_period_usd:
        raise ValueError("Item 28 cumulative amount cannot be less than Item 26 current period amount.")
    return {
        "mandatory_90d_manual_review": False,
        "policy_authority": "Oct-9-2025-Interagency-SAR-FAQs",
        "item26_usd": item26_period_usd,
        "item28_cumulative_usd": item28_cumulative_usd
    }

def deploy_continuing_tracker(events_client=None, rule_name="fincen-continuing-sar-risk-check"):
    verify_account_lock()
    events = events_client or boto3.client("events", region_name="us-east-1")
    try:
        paginator = events.get_paginator("list_rules")
        existing = [r["Name"] for page in paginator.paginate() for r in page.get("Rules", [])]
        if rule_name not in existing:
            events.put_rule(Name=rule_name, ScheduleExpression="rate(7 days)", State="ENABLED")
        return {"rule_name": rule_name, "review_model": "RISK_BASED_INTERNAL_CONTROLS"}
    except ClientError as exc:
        raise RuntimeError(f"EventBridge error: {exc.response['Error']['Code']}") from exc

def cleanup_resources(events_client=None, rule_name="fincen-continuing-sar-risk-check"):
    events = events_client or boto3.client("events", region_name="us-east-1")
    try:
        events.delete_rule(Name=rule_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return True

if __name__ == "__main__":
    print(validate_continuing_sar_cycle(135, 18000.0, 45000.0))
