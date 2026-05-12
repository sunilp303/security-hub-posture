"""Enables EBS default encryption for the account region (EC2.7)."""

import boto3

ec2 = boto3.client("ec2")


def remediate(finding: dict) -> str:
    status = ec2.get_ebs_encryption_by_default()
    if status.get("EbsEncryptionByDefault"):
        return "EBS default encryption already enabled — no change needed"

    ec2.enable_ebs_encryption_by_default()
    return "Enabled EBS encryption by default for this account/region"
