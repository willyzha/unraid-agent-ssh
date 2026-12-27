#!/usr/bin/env bash
# Sync upstream/main + local PR branch(es) onto `personal`, run tests, build
# the Linux amd64 .txz, update plugin/unraid-agent-ssh.plg, push origin/personal,
# and publish a GitHub release on willyzha/unraid-agent-ssh.
#
# Usage:
#   ./scripts/sync-personal.sh [--no-push] [--skip-tests] [--full-test] [--version YYYY.MM.DD.HHMM]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

OWNER="willyzha"
REPO_NAME="unraid-agent-ssh"
BRANCH="personal"
FEATURE_BRANCHES=(
  "feat/timed-write-leases"
)

PUSH=1
RUN_TESTS=1
FULL_TEST=0
VER="$(date +%Y.%m.%d.%H%M)"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-push) PUSH=0; shift ;;
    --skip-tests) RUN_TESTS=0; shift ;;
    --full-test) FULL_TEST=1; shift ;;
    --version) VER="${2:?missing version}"; shift 2 ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0 ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2 ;;
  esac
done

GIT_ID=()
if [[ -z "$(git config user.name || true)" ]]; then
  GIT_ID=(-c user.name="Willy Zhang" -c user.email="willyzha@gmail.com")
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "ERROR: working tree has uncommitted changes; commit or stash first." >&2
  exit 1
fi

echo "==> Fetching upstream and origin..."
git fetch upstream
git fetch origin

echo "==> Switching to ${BRANCH}..."
git checkout "$BRANCH"

echo "==> Merging upstream/main..."
git "${GIT_ID[@]}" merge --no-edit upstream/main

for fb in "${FEATURE_BRANCHES[@]}"; do
  if git show-ref --verify --quiet "refs/heads/$fb"; then
    echo "==> Merging feature branch ${fb}..."
    git "${GIT_ID[@]}" merge --no-edit "$fb"
  elif git show-ref --verify --quiet "refs/remotes/origin/$fb"; then
    echo "==> Merging origin/${fb}..."
    git "${GIT_ID[@]}" merge --no-edit "origin/$fb"
  else
    echo "WARN: branch $fb not found; skipping."
  fi
done

if (( RUN_TESTS == 1 )); then
  echo "==> Running unit tests (Docker)..."
  make docker-unit
  if (( FULL_TEST == 1 )); then
    echo "==> Running full integration tests (Docker)..."
    make docker-test
  fi
fi

echo "==> Building ${REPO_NAME} v${VER} (linux/amd64)..."
rm -rf dist
mkdir -p dist
if command -v go >/dev/null 2>&1; then
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -buildvcs=false -trimpath \
    -ldflags "-s -w -X main.Version=${VER}" \
    -o "dist/${REPO_NAME}-linux-amd64" \
    "./cmd/${REPO_NAME}"
else
  docker run --rm \
    -u "$(id -u):$(id -g)" \
    -e GOCACHE=/tmp/gocache \
    -e GOPATH=/tmp/gopath \
    -e CGO_ENABLED=0 \
    -e GOOS=linux \
    -e GOARCH=amd64 \
    -v "$REPO_ROOT:/work" \
    -w /work \
    golang:1.23-bookworm \
    go build -buildvcs=false -trimpath \
      -ldflags "-s -w -X main.Version=${VER}" \
      -o "dist/${REPO_NAME}-linux-amd64" \
      "./cmd/${REPO_NAME}"
fi

echo "==> Packaging dist/${REPO_NAME}-${VER}.txz..."
./packaging/build-txz.sh "$VER" "dist/${REPO_NAME}-linux-amd64"
TXZ="dist/${REPO_NAME}-${VER}.txz"
SHA_FILE="${TXZ}.sha256"
SHA256="$(awk '{print $1}' "$SHA_FILE")"

UPSTREAM_SHA="$(git rev-parse --short upstream/main)"
FEATURES_STR="$(IFS=', '; echo "${FEATURE_BRANCHES[*]}")"

python3 - "$VER" "$SHA256" "$OWNER" "$REPO_NAME" "$BRANCH" "$UPSTREAM_SHA" "$FEATURES_STR" <<'PY'
import re, sys
from pathlib import Path

ver, sha256, owner, repo, branch, upstream_sha, features = sys.argv[1:8]
p = Path("plugin/unraid-agent-ssh.plg")
txt = p.read_text(encoding="utf-8")
txt = re.sub(r'(<!ENTITY author\s+")[^"]+(")', rf'\g<1>{owner}\g<2>', txt, count=1)
txt = re.sub(r'(<!ENTITY version\s+")[^"]+(")', rf'\g<1>{ver}\g<2>', txt, count=1)
txt = re.sub(
    r'(<!ENTITY gitURL\s+")[^"]+(")',
    rf'\g<1>https://raw.githubusercontent.com/&author;/&name;/{branch}\g<2>',
    txt,
    count=1,
)
txt = re.sub(
    r'(<!ENTITY txzURL\s+")[^"]+(")',
    r'\g<1>https://github.com/&author;/&name;/releases/download/v&version;/&name;-&version;.txz\g<2>',
    txt,
    count=1,
)
txt = re.sub(r'(<!ENTITY txzSHA256\s+")[^"]+(")', rf'\g<1>{sha256}\g<2>', txt, count=1)

heading = f"### {ver}\n"
if heading not in txt:
    entry = (
        f"### {ver}\n"
        f"- Personal fork build (`{owner}/{repo}` `{branch}`, upstream `{upstream_sha}` + `{features}`).\n\n"
    )
    txt = txt.replace("<CHANGES>\n", "<CHANGES>\n" + entry, 1)

p.write_text(txt, encoding="utf-8")
PY

PLG_SHA="$(sed -n 's/.*<!ENTITY txzSHA256[[:space:]]*"\([^"]*\)".*/\1/p' plugin/unraid-agent-ssh.plg)"
if [[ "$PLG_SHA" != "$SHA256" ]]; then
  echo "ERROR: SHA256 mismatch in .plg ($PLG_SHA vs $SHA256)" >&2
  exit 1
fi
echo "==> SHA256 verified: ${SHA256}"

git add plugin/unraid-agent-ssh.plg
if ! git diff --cached --quiet; then
  git "${GIT_ID[@]}" commit -m "chore(personal): release v${VER}"
fi

if (( PUSH == 1 )); then
  echo "==> Pushing ${BRANCH} to origin..."
  git push -u origin "$BRANCH"

  echo "==> Creating GitHub release v${VER} on ${OWNER}/${REPO_NAME}..."
  gh release create "v${VER}" \
    -R "${OWNER}/${REPO_NAME}" \
    --target "$BRANCH" \
    --title "v${VER} (Personal Build)" \
    --notes "Personal fork build from \`${OWNER}/${REPO_NAME}\` \`${BRANCH}\` (upstream \`${UPSTREAM_SHA}\` + \`${FEATURES_STR}\`)." \
    "$TXZ" \
    "$SHA_FILE"

  echo "==> Cleaning dist/..."
  rm -rf dist
fi

echo "==> Done! Unraid plugin URL:"
echo "    https://raw.githubusercontent.com/${OWNER}/${REPO_NAME}/${BRANCH}/plugin/unraid-agent-ssh.plg"
