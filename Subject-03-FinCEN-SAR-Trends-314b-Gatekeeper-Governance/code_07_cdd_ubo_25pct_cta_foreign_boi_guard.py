# Topic: CDD & CTA BOI
# Keywords/Synonyms: 31 CFR 1010.230, CTA
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [4]
import boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = '123456789012'
LEAST_PRIVILEGE_POLICY = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Action': ['ssm:PutParameter', 'ssm:DeleteParameter', 'sqs:CreateQueue', 'sqs:DeleteQueue', 's3:CreateBucket', 's3:DeleteBucket'], 'Resource': '*'}]}
def verify_account_lock(sts_client=None):
    if (sts_client or boto3.client('sts', region_name='us-east-1')).get_caller_identity().get('Account') != EXPECTED_ACCOUNT_ID: raise PermissionError('Mismatch')
    return True
def validate_shell_company_ubo(o, c, f, b):
    if not o or not c or (f and not b): raise ValueError('Violation')
    return {'cta_foreign_boi_required': f}
def deploy_cdd_ubo_flag(ssm_client=None): verify_account_lock()
def cleanup_resources(ssm_client=None): return True
