# GitHub Actions Workflows

This directory contains GitHub Actions workflow files for the Sentinel SIEM project.

Workflows in this directory automate CI/CD pipelines, release processes, security scanning, and Docker image builds. Each workflow is defined as a YAML file and is triggered by specific events (e.g., push, pull request, release, or manual dispatch).

## Available Workflows

- `ci.yml` — Continuous Integration pipeline
- `release.yml` — Automated release process
- `security-scan.yml` — Security vulnerability scanning
- `docker-build.yml` — Docker image building and publishing