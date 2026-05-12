"""Revokes unrestricted SSH (22) and RDP (3389) ingress from Security Groups (EC2.18, EC2.19)."""

import boto3

ec2 = boto3.client("ec2")

RESTRICTED_PORTS = [22, 3389]
OPEN_CIDRS = ["0.0.0.0/0", "::/0"]


def remediate(finding: dict) -> str:
    resources = finding.get("Resources", [])
    sg_id = resources[0].get("Id", "").split("/")[-1] if resources else ""

    sgs = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"]
    if not sgs:
        return f"Security group {sg_id} not found"

    sg = sgs[0]
    revoked = []

    for perm in sg.get("IpPermissions", []):
        from_port = perm.get("FromPort", 0)
        to_port = perm.get("ToPort", 65535)

        # Collect all restricted ports covered by this single permission entry.
        # Do NOT loop-and-revoke per port: a rule covering 0-65535 would trigger
        # two revoke calls for the same permission, causing InvalidPermission.NotFound.
        covered_ports = [p for p in RESTRICTED_PORTS if from_port <= p <= to_port]
        if not covered_ports:
            continue

        open_ipv4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") in OPEN_CIDRS]
        open_ipv6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") in OPEN_CIDRS]

        if open_ipv4 or open_ipv6:
            revoke_perm = {k: v for k, v in perm.items() if k in ("IpProtocol", "FromPort", "ToPort")}
            if open_ipv4:
                revoke_perm["IpRanges"] = open_ipv4
            if open_ipv6:
                revoke_perm["Ipv6Ranges"] = open_ipv6

            ec2.revoke_security_group_ingress(
                GroupId=sg_id,
                IpPermissions=[revoke_perm],
            )
            revoked.extend(str(p) for p in covered_ports)

    ports_str = ", ".join(revoked) if revoked else "none"
    return f"Revoked open ingress on port(s) {ports_str} from security group {sg_id}"
