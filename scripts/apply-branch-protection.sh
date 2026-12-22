#!/usr/bin/env bash
# Apply GitHub branch protection rules from .github/branch-protection.json
# to the default branch (default: master).
#
# Prerequisites:
#   - GitHub CLI (`gh`) installed and authenticated with repo admin permissions
#
# Usage:
#   ./scripts/apply-branch-protection.sh [owner/repo] [branch]
#
# Example:
#   ./scripts/apply-branch-protection.sh Kevin737866/stellar-identity-credentials-sdk master

set -euo pipefail

REPO="${1:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}"
BRANCH="${2:-master}"
CONFIG_FILE=".github/branch-protection.json"

if [ ! -f "$CONFIG_FILE" ]; then
  echo "Error: $CONFIG_FILE not found. Run this script from the repository root." >&2
  exit 1
fi

echo "Applying branch protection to ${REPO}@${BRANCH} using ${CONFIG_FILE}..."

gh api \
  --method PUT \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "/repos/${REPO}/branches/${BRANCH}/protection" \
  --input "$CONFIG_FILE" > /dev/null

echo "Branch protection applied successfully. Active required checks:"
gh api \
  -H "Accept: application/vnd.github+json" \
  "/repos/${REPO}/branches/${BRANCH}/protection/required_status_checks" \
  --jq '{strict: .strict, contexts: .contexts}'
