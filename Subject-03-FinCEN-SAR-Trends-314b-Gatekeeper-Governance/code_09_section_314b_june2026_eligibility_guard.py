# Topic: 314b Eligibility
# Keywords/Synonyms: 314b, June 2026
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [5, 6]
import boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = '123456789012'
LEAST_PRIVILEGE_POLICY = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Action': ['ssm:PutParameter', 'ssm:DeleteParameter', 'sqs:CreateQueue', 'sqs:DeleteQueue', 's3:CreateBucket', 's3:DeleteBucket'], 'Resource': '*'}]}
def verify_account_lock(sts_client=None):
    if (sts_client or boto3.client('sts', region_name='us-east-1')).get_caller_identity().get('Account') != EXPECTED_ACCOUNT_ID: raise PermissionError('Mismatch')
    return True
def verify_314b_counterparty(sec, sr, ra):
    if sec.upper() not in {'BANK','CASINO','MSB','BROKER_DEALER','INSURANCE'} or not sr or not ra: raise ValueError('Violation')
    return {'safe_harbor': '31-CFR-1010.540-ACTIVE'}
def deploy_314b_registry_flag(ssm_client=None): verify_account_lock()
def cleanup_resources(ssm_client=None): return True
