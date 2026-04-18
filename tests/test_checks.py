# tests/test_checks.py

"""Tests using moto to mock AWS APIs."""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws

from cloud_auditor.checks.s3 import S3Checker
from cloud_auditor.checks.iam import IAMChecker
from cloud_auditor.checks.security_groups import SecurityGroupChecker
from cloud_auditor.checks.ec2 import EC2Checker
from cloud_auditor.checks.cloudtrail import CloudTrailChecker
from cloud_auditor.models import Severity


@pytest.fixture
def aws_session():
    """Create a boto3 session for mocked AWS."""
    return boto3.Session(region_name="us-east-1")


# -- S3 --

class TestS3Checker:
    @mock_aws
    def test_no_buckets(self, aws_session):
        checker = S3Checker(aws_session, "us-east-1")
        report = checker.run()
        assert len(report.findings) == 0

    @mock_aws
    def test_unencrypted_bucket(self, aws_session):
        s3 = aws_session.client("s3")
        s3.create_bucket(Bucket="test-bucket")

        checker = S3Checker(aws_session, "us-east-1")
        report = checker.run()

        # should flag missing encryption and versioning at minimum
        check_ids = {f.check_id for f in report.findings}
        assert "S3-002" in check_ids or "S3-003" in check_ids

    @mock_aws
    def test_public_policy_flagged(self, aws_session):
        s3 = aws_session.client("s3")
        s3.create_bucket(Bucket="public-bucket")

        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::public-bucket/*",
            }],
        }
        s3.put_bucket_policy(Bucket="public-bucket", Policy=json.dumps(policy))

        checker = S3Checker(aws_session, "us-east-1")
        report = checker.run()

        critical = [f for f in report.findings if f.check_id == "S3-004"]
        assert len(critical) > 0
        assert critical[0].severity == Severity.CRITICAL


# -- Security Groups --

class TestSecurityGroupChecker:
    @mock_aws
    def test_open_ssh(self, aws_session):
        ec2 = aws_session.client("ec2")
        sg = ec2.create_security_group(
            GroupName="test-sg", Description="test",
        )
        sg_id = sg["GroupId"]

        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        checker = SecurityGroupChecker(aws_session, "us-east-1")
        report = checker.run()

        ssh_findings = [f for f in report.findings if "SSH" in f.title]
        assert len(ssh_findings) > 0
        assert ssh_findings[0].severity == Severity.CRITICAL

    @mock_aws
    def test_restricted_sg_clean(self, aws_session):
        ec2 = aws_session.client("ec2")
        sg = ec2.create_security_group(
            GroupName="restricted-sg", Description="test",
        )
        sg_id = sg["GroupId"]

        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }],
        )

        checker = SecurityGroupChecker(aws_session, "us-east-1")
        report = checker.run()

        # 443 from private range should not be flagged
        dangerous = [f for f in report.findings if f.check_id == "SG-002"]
        assert len(dangerous) == 0

    @mock_aws
    def test_all_traffic_open(self, aws_session):
        ec2 = aws_session.client("ec2")
        sg = ec2.create_security_group(GroupName="wide-open", Description="test")
        sg_id = sg["GroupId"]

        ec2.authorize_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        checker = SecurityGroupChecker(aws_session, "us-east-1")
        report = checker.run()

        all_open = [f for f in report.findings if f.check_id == "SG-001"]
        assert len(all_open) > 0


# -- EC2 --

class TestEC2Checker:
    @mock_aws
    def test_unencrypted_volume(self, aws_session):
        ec2 = aws_session.client("ec2")
        ec2.create_volume(
            AvailabilityZone="us-east-1a",
            Size=10,
            Encrypted=False,
        )

        checker = EC2Checker(aws_session, "us-east-1")
        report = checker.run()

        vol_findings = [f for f in report.findings if f.check_id == "EC2-004"]
        assert len(vol_findings) > 0


# -- CloudTrail --

class TestCloudTrailChecker:
    @mock_aws
    def test_no_trails(self, aws_session):
        checker = CloudTrailChecker(aws_session, "us-east-1")
        report = checker.run()

        critical = [f for f in report.findings if f.check_id == "CT-001"]
        assert len(critical) == 1
        assert critical[0].severity == Severity.CRITICAL


# -- Models --

class TestModels:
    def test_report_merge(self):
        from cloud_auditor.models import AuditReport, Finding, Severity

        r1 = AuditReport()
        r1.add_finding(Finding(
            check_id="T-1", title="test", severity=Severity.HIGH,
            service="test", resource="res", description="d", remediation="r",
        ))
        r1.checks_run.append("check_a")

        r2 = AuditReport()
        r2.add_finding(Finding(
            check_id="T-2", title="test2", severity=Severity.LOW,
            service="test", resource="res2", description="d2", remediation="r2",
        ))
        r2.checks_run.append("check_b")

        r1.merge(r2)
        assert len(r1.findings) == 2
        assert "check_b" in r1.checks_run

    def test_severity_ordering(self):
        assert Severity.CRITICAL < Severity.HIGH
        assert Severity.HIGH < Severity.MEDIUM

    def test_finding_to_dict(self):
        from cloud_auditor.models import Finding, Severity
        f = Finding(
            check_id="X-1", title="t", severity=Severity.HIGH,
            service="s", resource="r", description="d", remediation="rem",
        )
        d = f.to_dict()
        assert d["severity"] == "HIGH"
        assert d["check_id"] == "X-1"
