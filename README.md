# Cloud Security Auditor

Automated security audit tool for AWS configurations. Scans against CIS benchmarks and best practices, generates actionable reports with severity ratings and remediation steps.

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Tests](https://img.shields.io/badge/tests-passing-brightgreen)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)

## Features

- **6 service areas**: S3, IAM, Security Groups, EC2, RDS, CloudTrail
- **30+ individual checks** mapped to CIS AWS Foundations Benchmark v1.5
- **Multi-region scanning** across all enabled AWS regions
- **Proper pagination** on all API calls (handles large accounts)
- **Retry logic** with exponential backoff for API throttling
- **HTML and JSON reports** with severity-grouped findings and remediation
- **CI/CD integration**: exit code 2 for critical, 1 for high, 0 for clean
- Fully typed codebase with moto-based test suite

## Quick Start

```bash
git clone https://github.com/yourusername/cloud-security-auditor.git
cd cloud-security-auditor
pip install -e ".[dev]"

# run all checks (requires configured AWS credentials)
python -m cloud_auditor

# specific checks and region
python -m cloud_auditor --checks s3,iam,security_groups --region us-west-2

# multi-region scan
python -m cloud_auditor --all-regions

# JSON output for pipeline integration
python -m cloud_auditor --format json --output results.json
```

### Docker

```bash
docker build -t cloud-auditor .
docker run --rm \
    -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_DEFAULT_REGION \
    -v $(pwd)/output:/app/output \
    cloud-auditor --all-regions --format both
```

## Required AWS Permissions

The tool uses read-only access. See `README.md` for minimal IAM policy.

## Testing

```bash
pytest                                         # all tests
pytest --cov=cloud_auditor --cov-report=term   # with coverage
pytest tests/test_checks.py -v                 # specific module
```

Tests use `moto` to mock AWS APIs, so no real AWS account is needed.

## Project Structure

```
├── cloud_auditor/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── exceptions.py
│   ├── models.py
│   ├── retry.py
│   ├── checks/
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── s3.py
│   │   ├── iam.py
│   │   ├── security_groups.py
│   │   ├── ec2.py
│   │   ├── rds.py
│   │   └── cloudtrail.py
│   └── reporter.py
├── tests/
├── pyproject.toml
├── Dockerfile
└── .github/workflows/ci.yml
```

## License

MIT
