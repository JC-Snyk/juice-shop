#!/usr/bin/env bash
# Usage: snyk-new-issues.sh <master.sarif> <pull-request.sarif>
#
# Prints the Snyk issues in the pull request scan that are not in the master
# scan, and exits 1 if there are any.
#
# Issues are matched by rule and file, plus Snyk Code's fuzzy fingerprint when
# the result has one, so moving existing code around doesn't count as new.
# When a file has more issues of a rule than master had, every issue of that
# rule in the file is listed, because SARIF can't tell which one is new.
set -euo pipefail

new_issues=$(jq -rn --slurpfile master "$1" --slurpfile pr "$2" '
  def key: [.ruleId, .locations[0].physicalLocation.artifactLocation.uri, (.fingerprints["1"] // "")] | join("|");
  def results($sarif): [$sarif[0].runs[]?.results[]?];

  (results($master) | group_by(key) | map({key: (.[0] | key), value: length}) | from_entries) as $on_master
  | results($pr) | group_by(key) | map(select(length > ($on_master[.[0] | key] // 0))) | flatten[]
  | .locations[0] as $loc
  | [ .level, .ruleId,
      ($loc.physicalLocation.artifactLocation.uri + ($loc.physicalLocation.region.startLine | if . then ":\(.)" else "" end)),
      ($loc.logicalLocations[0].fullyQualifiedName // "") ]
  | map(select(. != "")) | join("  ")')

if [ -z "$new_issues" ]; then
  echo "No new issues."
  exit 0
fi

echo "New issues introduced by this pull request ($(wc -l <<< "$new_issues" | tr -d ' ')):"
echo "$new_issues"
exit 1
