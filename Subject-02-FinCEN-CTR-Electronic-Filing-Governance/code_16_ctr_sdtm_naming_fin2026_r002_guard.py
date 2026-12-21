# Topic: FinCEN CTR SDTM XML File Naming (CTRXST) & FinCEN Order FIN-2026-R002 Relief Guard
# Keywords/Synonyms: SDTM File Naming, CTRXST.YYYYMMDDhhmmss.ORGNAME.xml, FIN-2026-R002, Dec 30 2026 Relief
# Cloud, Pillar & Subject: AWS | Pillar-11-Regulatory-Reporting | Subject-02-FinCEN-CTR-Governance
# Linked Notes: Subject-02 (Note 57) -> Notes [1, 6]

from datetime import datetime, timezone
import re
import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "CTRSDTMNamingAuditParam",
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

def validate_sdtm_filename_and_relief(filename, due_date_iso):
    if filename.startswith("BCTRST."):
        raise ValueError("Schema 2.0 Violation: Legacy ASCII prefix 'BCTRST.' is retired; use 'CTRXST.' XML.")
    if not re.fullmatch(r"CTRXST\.\d{14}\.[A-Z0-9_]+\.xml", filename):
        raise ValueError("SDTM Naming Violation: Must match CTRXST.YYYYMMDDhhmmss.ORGNAME.xml.")
    due_dt = datetime.fromisoformat(due_date_iso).replace(tzinfo=timezone.utc)
    start_relief = datetime(2026, 11, 18, tzinfo=timezone.utc)
    end_relief = datetime(2026, 12, 29, tzinfo=timezone.utc)
    eligible = start_relief <= due_dt <= end_relief
    return {"filename": filename, "fin2026_r002_dec30_relief": eligible}

def deploy_sdtm_naming_flag(ssm_client=None, param_name="/fincen/ctr/sdtm_ctrxst_lock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        paginator = ssm.get_paginator("describe_parameters")
        keys = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in keys:
            ssm.put_parameter(Name=param_name, Value="CTRXST_XML_FIN2026_R002", Type="String", Overwrite=True)
        return {"parameter": param_name}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/fincen/ctr/sdtm_ctrxst_lock"):
    ssm = ssm_client or boto3.client("ssm", region_name="us-east-1")
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_sdtm_filename_and_relief("CTRXST.20261215103000.ACMEBANK.xml", "2026-12-10"))
