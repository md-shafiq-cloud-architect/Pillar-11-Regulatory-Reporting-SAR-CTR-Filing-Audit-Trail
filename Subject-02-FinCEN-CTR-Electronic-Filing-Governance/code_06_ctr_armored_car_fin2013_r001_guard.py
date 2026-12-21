# Topic: FinCEN CTR Armored Car Service Contract Routing (Item 2d Customer vs Item 24a Bank) Guard
# Keywords/Synonyms: Armored Car Service, FIN-2013-R001, Item 2d Courier, Item 24a Bank Contract
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 4, 5, 6]

import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ArmoredCarRoutingParam",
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

def route_armored_car_filing(contract_party, personal_id_collected=False):
    party = contract_party.upper()
    if party not in {"CUSTOMER", "BANK"}:
        raise ValueError("Contract party must be CUSTOMER or BANK.")
    if personal_id_collected:
        raise ValueError("FIN-2013-R001 Rule: Do not collect individual armored car employee IDs.")
    if party == "CUSTOMER":
        return {"part1_item2d_courier_entity": True, "part2_item24a_armored_car": False}
    return {"part1_item2d_courier_entity": False, "part2_item24a_armored_car": True}

def deploy_acs_policy_flag(ssm_client=None, param_name="/fincen/ctr/acs_fin2013_r001_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="FIN_2013_R001_ACS_ROUTING", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/acs_fin2013_r001_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(route_armored_car_filing("CUSTOMER", personal_id_collected=False))
