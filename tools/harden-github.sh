#!/usr/bin/env bash
# Repository settings that cannot live in git: run once by the repository owner (needs `gh auth login` with admin
# rights on the repo). Each step prints what it changes. Safe to re-run.
#
#   ./tools/harden-github.sh            # uses the current repository (gh repo view)
#
# Why (assignment 2, "Wie mag de self-hosted runner gebruiken in een publieke repo?"): a pull request from a fork runs
# the workflow file *from that PR*, so it can add a job with `runs-on: [self-hosted, ...]`. The `if:` on our deploy
# job protects nothing against that. Only these settings do.
set -euo pipefail
REPO="${1:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"
ME_ID="$(gh api user --jq .id)"
echo "Hardening $REPO"

echo "1. Fork PRs: every outside contributor needs an approval before any workflow runs"
gh api -X PUT "repos/$REPO/actions/permissions/fork-pr-contributor-approval" -f approval_policy=all_external_contributors

echo "2. Environment 'production': deploy only from main, after a review by the owner"
gh api -X PUT "repos/$REPO/environments/production" --input - <<JSON
{ "reviewers": [{ "type": "User", "id": $ME_ID }],
  "prevent_self_review": false,
  "deployment_branch_policy": { "protected_branches": true, "custom_branch_policies": false } }
JSON

echo "3. Branch protection on main: all security jobs must be green, no force-push, no deletion"
gh api -X PUT "repos/$REPO/branches/main/protection" --input - <<'JSON'
{ "required_status_checks": { "strict": true, "contexts": [
    "Secret scanning (Gitleaks) - DSOMM \"Test for stored secrets\"",
    "SCA (OSV-Scanner + NuGet audit) - DSOMM \"Software Composition Analysis\"",
    "SAST (Semgrep, blocking) - DSOMM \"Static analysis for all self written components\"",
    "Build + security unit tests - DSOMM \"Security unit tests for important components\"",
    "Integration - full stack behind the WAF + e2e security tests - DSOMM \"Security integration tests\"" ] },
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false }
JSON

echo "4. Dependabot alerts + security updates on"
gh api -X PUT "repos/$REPO/vulnerability-alerts"
gh api -X PUT "repos/$REPO/automated-security-fixes"

echo "5. Dismiss the two CodeQL alerts that security/AANVAARDE-BEVINDINGEN.md accepts (rows 5 and 6), with the reason"
for rule in cs/log-forging js/file-access-to-http; do
  for n in $(gh api "repos/$REPO/code-scanning/alerts?state=open&per_page=100" --jq ".[] | select(.rule.id==\"$rule\") | .number"); do
    gh api -X PATCH "repos/$REPO/code-scanning/alerts/$n" -f state=dismissed -f dismissed_reason="false positive" \
      -f dismissed_comment="Accepted with reason in security/AANVAARDE-BEVINDINGEN.md"
    echo "   dismissed alert #$n ($rule)"
  done
done

cat <<'TXT'
6. By hand, only when a self-hosted runner is registered:
   - in an organization: put it in a runner group limited to this repository, to the workflow `pipeline.yml` and to
     refs/heads/main. A personal account has no runner groups: then GitHub's advice is not to use a self-hosted
     runner on a public repository at all (make the repo private, or deploy by pulling from the server);
   - prefer an ephemeral runner (`./config.sh --ephemeral`) in a VM without access to anything but the app;
   - then set the repository variable DEPLOY_ENABLED=true.
Done.
TXT
