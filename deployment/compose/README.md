# Compose

This directory contains Docker Compose configuration files for orchestrating the Sentinel SIEM services.

## Purpose

The compose files in this directory define multi-container Docker deployments for local development, staging, and production environments. They manage service networking, volume mounts, environment variables, and port mappings.

## Contents

- **docker-compose.yml** — Production Docker Compose configuration for the Sentinel SIEM stack.
- **docker-compose.dev.yml** — Development Docker Compose configuration with debug tooling and hot-reload support.
