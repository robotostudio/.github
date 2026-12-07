#!/usr/bin/env bash
# Org rule: every active repo uses Renovate with the org preset, and Dependabot does no version updates.
# Lists each non-archived repo pushed in the last 90 days that breaks the rule, and exits 1 if any does.
# Needs GH_TOKEN with read access to every org repo's contents.
set -euo pipefail

ORG="${ORG:-robotostudio}"
PRESET="local>robotostudio/.github"

# One GraphQL call per 20 repos: each candidate config file is read by its HEAD blob.
# Renovate config paths: https://docs.renovatebot.com/configuration-options/
QUERY='query($org: String!, $endCursor: String) {
  organization(login: $org) {
    repositories(first: 20, after: $endCursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        name isArchived pushedAt
        a: object(expression: "HEAD:renovate.json") { ... on Blob { text } }
        b: object(expression: "HEAD:renovate.json5") { ... on Blob { text } }
        c: object(expression: "HEAD:.github/renovate.json") { ... on Blob { text } }
        d: object(expression: "HEAD:.github/renovate.json5") { ... on Blob { text } }
        e: object(expression: "HEAD:.renovaterc") { ... on Blob { text } }
        f: object(expression: "HEAD:.renovaterc.json") { ... on Blob { text } }
        g: object(expression: "HEAD:.renovaterc.json5") { ... on Blob { text } }
        h: object(expression: "HEAD:package.json") { ... on Blob { text } }
        dy: object(expression: "HEAD:.github/dependabot.yml") { ... on Blob { text } }
        dz: object(expression: "HEAD:.github/dependabot.yaml") { ... on Blob { text } }
      }
    }
  }
}'

ALLOWLIST="$(dirname "$0")/renovate-audit-allowlist.txt"

# A dependabot entry with open-pull-requests-limit: 0 does security updates only, so it is allowed.
# ponytail: counts entries by text, not by YAML parse; switch to yq if a repo's file outgrows this.
# Emits one line per active repo: name, has the preset (true/false), has version updates (true/false).
repos=$(gh api graphql --paginate -f org="$ORG" -f query="$QUERY" --jq '
  .data.organization.repositories.nodes[]
  | select(.isArchived | not)
  | select(.pushedAt > (now - 90 * 86400 | todate))
  | ([.a, .b, .c, .d, .e, .f, .g, .h] | map(.text // "") | any(contains("local>robotostudio/.github"))) as $renovate
  | ((.dy.text // .dz.text // "") as $d
     | ([$d | scan("package-ecosystem")] | length) > ([$d | scan("open-pull-requests-limit:\\s*0\\b")] | length)) as $dependabot
  | "\(.name) \($renovate) \($dependabot)"
')

# The allow list excuses a missing Renovate config only. Version updates fail for every repo.
problems=$(printf '%s\n' "$repos" | awk -v preset="$PRESET" '
  FILENAME == ARGV[1] { if ($1 !~ /^(#|$)/) allowed[$1] = 1; next }
  {
    msg = ""
    if ($2 == "false" && !($1 in allowed)) msg = msg " no renovate config extending " preset ";"
    if ($3 == "true") msg = msg " dependabot.yml has version updates;"
    if (msg != "") print $1 ":" msg
  }
' "$ALLOWLIST" - | sort)

if [ -z "$problems" ]; then
  echo "Every active $ORG repo uses Renovate with $PRESET."
  exit 0
fi

count=$(printf '%s\n' "$problems" | wc -l | tr -d ' ')
echo "::error::$count active $ORG repos break the Renovate rule. See the list below."
printf '%s\n' "$problems"
cat <<EOF

Fix each repo in one PR:
  1. Add renovate.json: {"\$schema": "https://docs.renovatebot.com/renovate-schema.json", "extends": ["$PRESET"]}
     A repo with its own presets lists them first and "$PRESET" last, so the org policy wins.
  2. Delete the version-update entries from .github/dependabot.yml, or the file if nothing else is in it.
     Leave Dependabot alerts on: Renovate reads them to open CVE PRs.
An archived repo is skipped. Archive a dead repo rather than adding config to it.
A repo fixed this way leaves scripts/renovate-audit-allowlist.txt in the same week: delete its line.
EOF
exit 1
