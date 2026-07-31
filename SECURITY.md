# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability within Sentinel SIEM, please send an email to security@sentinel-siem.com. All security vulnerabilities will be promptly addressed.

Please include the following information in your report:

- Type of vulnerability
- Full paths of source file(s) related to the vulnerability
- The location of the affected source code (tag/branch/commit or direct URL)
- Any special configuration required to reproduce the issue
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code (if possible)
- Impact of the issue, including how an attacker might exploit it

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |
| < 0.1   | :x:                |

## Security Measures

### Code Security

- All code is scanned with bandit (Python) for security issues
- Dependencies are audited with pip-audit
- Secrets are scanned with gitleaks
- Static analysis with mypy (type safety)

### Infrastructure Security

- All data encrypted at rest (AES-256)
- All connections encrypted in transit (TLS 1.3)
- Role-based access control (RBAC)
- Multi-factor authentication support
- Audit logging for all administrative actions

### Development Security

- Pre-commit hooks prevent secret commits
- Environment variables for all configuration
- No hardcoded credentials
- Regular dependency updates

## Response Timeline

- **Initial response:** Within 48 hours
- **Assessment:** Within 1 week
- **Fix released:** Within 30 days for critical vulnerabilities

## Recognition

We appreciate the security research community and will acknowledge researchers who responsibly disclose vulnerabilities.
