#!/usr/bin/env bash
# Prints the CHANGELOG.md section of a version, for example: release-notes.sh 0.2.0
set -euo pipefail

version=$1
notes=$(awk -v version="$version" '
  /^## / { wanted = ($2 == version); next }
  wanted
' CHANGELOG.md)
if [ -z "${notes//[[:space:]]/}" ]; then
  echo "CHANGELOG.md has no section for $version" >&2
  exit 1
fi

# Links to files in the repository only work on the release page as full addresses.
repo_url="https://github.com/${GITHUB_REPOSITORY:-VallabhPatil3078/rusty-llmproxy}"
sed "s#](docs/#]($repo_url/blob/v$version/docs/#g" <<< "$notes"
