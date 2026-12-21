# Topic: EFE Field 38d & FIN-2022-A002
# Keywords/Synonyms: EFE, Field 38d, FIN-2022-A002
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [1, 5, 7]
import boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = '123456789012'
LEAST_PRIVILEGE_POLICY = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Action': ['ssm:PutParameter', 'ssm:DeleteParameter', 'sqs:CreateQueue', 'sqs:DeleteQueue', 's3:CreateBucket', 's3:DeleteBucket'], 'Resource': '*'}]}
def verify_account_lock(sts_client=None):
    if (sts_client or boto3.client('sts', region_name='us-east-1')).get_caller_identity().get('Account') != EXPECTED_ACCOUNT_ID: raise PermissionError('Mismatch')
    return True
def validate_efe_sar_filing(a, f, n2, nt):
    if a<60 or not f or 'EFE FIN-2022-A002' not in n2 or 'EFE FIN-2022-A002' not in nt: raise ValueError('Violation')
    return {'field38d': True}
def deploy_efe_guard_flag(ssm_client=None): verify_account_lock()
def cleanup_resources(ssm_client=None): return True
