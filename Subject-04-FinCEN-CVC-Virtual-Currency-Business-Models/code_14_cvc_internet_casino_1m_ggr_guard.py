# Topic: Internet Casino CVC Acceptance $1M Gross Gaming Revenue vs MSB Fallback Guard (Section 4.7)
# Keywords/Synonyms: Internet Casinos CVC, Section 4.7 FIN-2019-G001, 31 CFR 1010.100ff8i, 1 Million GGR
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-04-FinCEN-CVC-Business-Models
# Linked Notes: Subject-04 (Note 59) -> Notes [2]

DEFAULT_REGION = "us-east-1"
AUDIT_METADATA = {
    "standard": "FinCEN-FIN-2019-G001-BSA-Compliance",
    "environment": "hardened-production-guard",
    "zero_trust_account_lock": True
}

def get_audit_metadata():
    return dict(AUDIT_METADATA)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CVCInternetCasinoParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name="us-east-1")
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def classify_internet_casino_cvc_regime(annual_ggr_usd, accepts_and_transmits_cvc, registered_msb):
    if annual_ggr_usd > 1000000.0:
        return {"regime": "BSA_CASINO_REGULATIONS", "msb_exemption": "31-CFR-1010.100ff8i"}
    if accepts_and_transmits_cvc and not registered_msb:
        raise ValueError("FIN-2019-G001 Sec 4.7 Violation: Sub-$1M GGR online casino transmitting CVC is an MSB.")
    return {"regime": "MSB_MONEY_TRANSMITTER", "sec4_7_compliant": True}

def deploy_internet_casino_flag(ssm_client=None, param_name="/fincen/cvc/c14_internet_casino"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="INTERNET_CASINO_1M_GGR_FALLBACK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/cvc/c14_internet_casino"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(classify_internet_casino_cvc_regime(850000.0, True, True))
