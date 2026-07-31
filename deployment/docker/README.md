# Docker

This directory contains Dockerfiles used to build container images for the Sentinel SIEM platform.

## Purpose

The Dockerfiles in this directory define the containerized environments for the backend and frontend services of Sentinel SIEM. Each Dockerfile uses a multi-stage build to produce lean, production-ready images.

## Contents

- **Dockerfile.backend** — Builds the container image for the backend (API / processing) service.
- **Dockerfile.frontend** — Builds the container image for the frontend (UI) service.
