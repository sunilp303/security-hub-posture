"""Blocks all public access on S3 buckets flagged by Security Hub (S3.1, S3.2)."""

import boto3

s3 = boto3.client("s3")


def remediate(finding: dict) -> str:
    resources = finding.get("Resources", [])
    bucket_arn = resources[0].get("Id", "") if resources else ""
    # Resource ID format: arn:aws:s3:::bucket-name
    bucket_name = bucket_arn.split(":::")[-1]

    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return f"Enabled S3 Block Public Access on bucket {bucket_name}"
