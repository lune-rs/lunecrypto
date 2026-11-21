#!/bin/bash
# scripts/check-secrets.sh - fails if staged changes contain a secret
gitleaks git --staged --redact
