# Topic: FinCEN SAR Part II ISO 10383 MIC, Max-99 IPv4/IPv6, CUSIP & XML v1.7 Cyber Indicators Guard
# Keywords/Synonyms: Item 43 MIC Code, Item 44 99 IP Addresses, Item 45 CUSIP, CyberEventIndicators
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-01-FinCEN-SAR-Governance
# Linked Notes: Subject-01 (Note 56) -> Notes [3]

import ipaddress
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CyberTelemetryGuardParam",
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

def validate_market_and_cyber_telemetry(ip_list, mic_code=None, cusip_code=None, cyber_indicators=None):
    if len(ip_list) > 99:
        raise ValueError("Item 44 Violation: FinCEN SAR permits a maximum of 99 IP addresses per report.")
    for ip_str in ip_list:
        ipaddress.ip_address(ip_str)
    if mic_code and not re.fullmatch(r"[A-Z0-9]{4}", mic_code):
        raise ValueError("Item 43 Violation: ISO 10383 MIC code must be 4 uppercase alphanumeric characters.")
    if cusip_code and not re.fullmatch(r"[A-Z0-9]{9}", cusip_code):
        raise ValueError("Item 45 Violation: CUSIP identifier must be 9 alphanumeric characters.")
    return {
        "ip_count": len(ip_list),
        "mic": mic_code,
        "cusip": cusip_code,
        "xml_v1_7_cyber_indicators": cyber_indicators or []
    }

def deploy_cyber_telemetry_flag(ssm_client=None, param_name="/fincen/sar/part2_cyber_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="MAX99_IP_MIC_CUSIP_CYBER_V17", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/sar/part2_cyber_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_market_and_cyber_telemetry(["198.51.100.42", "2001:db8::1"], "XNYS", "037833100", ["C2_IP"]))
