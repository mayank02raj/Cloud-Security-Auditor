# cloud_auditor/cli.py

"""CLI for the cloud security auditor."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from typing import Any

import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound

from cloud_auditor import __version__
from cloud_auditor.exceptions import AuthenticationError
from cloud_auditor.models import AuditReport
from cloud_auditor.reporter import ReportGenerator

from cloud_auditor.checks.s3 import S3Checker
from cloud_auditor.checks.iam import IAMChecker
from cloud_auditor.checks.security_groups import SecurityGroupChecker
from cloud_auditor.checks.ec2 import EC2Checker
from cloud_auditor.checks.rds import RDSChecker
from cloud_auditor.checks.cloudtrail import CloudTrailChecker

logger = logging.getLogger(__name__)

CHECKS: dict[str, type] = {
    "s3": S3Checker,
    "iam": IAMChecker,
    "security_groups": SecurityGroupChecker,
    "ec2": EC2Checker,
    "rds": RDSChecker,
    "cloudtrail": CloudTrailChecker,
}

# common regions to scan in multi-region mode
COMMON_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-central-1",
    "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
]

# checks that are global (not region-specific)
GLOBAL_CHECKS = {"s3", "iam"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Cloud Security Auditor")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--checks", "-c", help=f"Comma-separated checks: {', '.join(CHECKS)}")
    p.add_argument("--region", "-r", default="us-east-1")
    p.add_argument("--all-regions", action="store_true", help="Scan all common regions")
    p.add_argument("--profile", "-p", default=None, help="AWS CLI profile")
    p.add_argument("--format", "-f", choices=["html", "json", "both"], default="html")
    p.add_argument("--output", "-o", default=None)
    p.add_argument("--output-dir", default="output")
    p.add_argument("--verbose", "-v", action="store_true")
    return p


def get_session(profile: str | None, region: str) -> tuple[boto3.Session, str]:
    """Create session and verify credentials."""
    try:
        session = boto3.Session(profile_name=profile, region_name=region) if profile else boto3.Session(region_name=region)
        identity = session.client("sts").get_caller_identity()
        account_id = identity["Account"]
        logger.info(f"Authenticated as {identity['Arn']}")
        return session, account_id
    except NoCredentialsError:
        raise AuthenticationError("No credentials found")
    except ProfileNotFound:
        raise AuthenticationError(f"Profile '{profile}' not found")
    except ClientError as e:
        raise AuthenticationError(str(e))


def run_audit(
    session: boto3.Session,
    region: str,
    checks_to_run: dict[str, type],
) -> AuditReport:
    """Run selected checks for a single region."""
    report = AuditReport()
    total = len(checks_to_run)

    for i, (name, cls) in enumerate(checks_to_run.items(), 1):
        logger.info(f"[{i}/{total}] {name} ({region})...")
        start = time.time()

        try:
            checker = cls(session=session, region=region)
            check_report = checker.run()
            report.merge(check_report)
            elapsed = time.time() - start
            logger.info(f"  {name}: {len(check_report.findings)} findings ({elapsed:.1f}s)")
        except Exception as e:
            logger.error(f"  {name} failed: {e}")
            report.add_error(name, str(e))

    return report


def run(args: argparse.Namespace) -> int:
    """Main entry point. Returns exit code."""
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)-7s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    # determine checks
    if args.checks:
        names = [c.strip() for c in args.checks.split(",")]
        invalid = [c for c in names if c not in CHECKS]
        if invalid:
            print(f"Unknown checks: {', '.join(invalid)}", file=sys.stderr)
            return 1
        selected = {n: CHECKS[n] for n in names}
    else:
        selected = CHECKS

    # authenticate
    session, account_id = get_session(args.profile, args.region)

    # determine regions
    if args.all_regions:
        regions = COMMON_REGIONS
    else:
        regions = [args.region]

    # run
    start_time = time.time()
    master_report = AuditReport(account_id=account_id, regions_scanned=regions)

    for region in regions:
        # global checks only need to run once
        if region == regions[0]:
            checks_for_region = selected
        else:
            checks_for_region = {k: v for k, v in selected.items() if k not in GLOBAL_CHECKS}

        if not checks_for_region:
            continue

        region_report = run_audit(session, region, checks_for_region)
        master_report.merge(region_report)

    elapsed = time.time() - start_time

    # generate reports
    reporter = ReportGenerator(output_dir=args.output_dir)

    if args.format in ("html", "both"):
        path = reporter.generate_html(master_report, filename=args.output if args.format == "html" else None)
        print(f"  HTML: {path}")

    if args.format in ("json", "both"):
        path = reporter.generate_json(master_report, filename=args.output if args.format == "json" else None)
        print(f"  JSON: {path}")

    _print_summary(master_report)
    print(f"\n  Completed in {elapsed:.1f}s\n")

    if master_report.critical_count > 0:
        return 2
    elif master_report.high_count > 0:
        return 1
    return 0


def _print_summary(report: AuditReport) -> None:
    s = report.summary()
    print("\n" + "=" * 60)
    print("  AUDIT SUMMARY")
    print("=" * 60)
    print(f"  Account:    {s['account_id']}")
    print(f"  Regions:    {', '.join(s['regions_scanned'])}")
    print(f"  Checks:     {', '.join(s['checks_run'])}")
    print(f"  Findings:   {s['total_findings']}")

    colors = {"CRITICAL": "\033[91m", "HIGH": "\033[93m", "MEDIUM": "\033[33m", "LOW": "\033[96m", "INFO": "\033[90m"}
    for sev, count in s.get("by_severity", {}).items():
        c = colors.get(sev, "")
        print(f"  {c}{sev:10s}: {count}\033[0m")

    if s["errors"]:
        print(f"\n  Errors: {s['errors']}")
    print("=" * 60)
