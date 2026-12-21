# Topic: Reg O 12 CFR 215
# Keywords/Synonyms: Reg O, 12 CFR 215
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-03-FinCEN-SAR-Trends-314b
# Linked Notes: Subject-03 (Note 58) -> Notes [2, 3]
import boto3
from botocore.exceptions import ClientError
EXPECTED_ACCOUNT_ID = '123456789012'
LEAST_PRIVILEGE_POLICY = {'Version': '2012-10-17', 'Statement': [{'Sid': 'S', 'Effect': 'Allow', 'Action': ['ssm:PutParameter', 'ssm:DeleteParameter', 'sqs:CreateQueue', 'sqs:DeleteQueue', 's3:CreateBucket', 's3:DeleteBucket'], 'Resource': '*'}]}
def verify_account_lock(sts_client=None):
    if (sts_client or boto3.client('sts', region_name='us-east-1')).get_caller_identity().get('Account') != EXPECTED_ACCOUNT_ID: raise PermissionError('Mismatch')
    return True
def evaluate_insider_reg_o_compliance(r, a, p, b):
    if r.upper() in {'DIRECTOR','OFFICER','EMPLOYEE'} and (p or not a or b>0): raise ValueError('Violation')
    return {'reg_o_compliant': True}
def deploy_reg_o_flag(ssm_client=None): verify_account_lock()
def cleanup_resources(ssm_client=None): return True
