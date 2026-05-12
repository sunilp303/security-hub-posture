"""Enforces IMDSv2 (HTTP tokens required) on EC2 instances (EC2.10)."""

import boto3

ec2 = boto3.client("ec2")


def remediate(finding: dict) -> str:
    resources = finding.get("Resources", [])
    instance_arn = resources[0].get("Id", "") if resources else ""
    # Resource ID format: arn:aws:ec2:region:account:instance/i-xxxxxxxxx
    instance_id = instance_arn.split("/")[-1]

    ec2.modify_instance_metadata_options(
        InstanceId=instance_id,
        HttpTokens="required",
        HttpEndpoint="enabled",
    )
    return f"Enforced IMDSv2 (HttpTokens=required) on instance {instance_id}"
