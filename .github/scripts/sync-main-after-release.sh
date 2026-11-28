#!/usr/bin/env bash
# After a final release tag is published, bring `main` up to the release line:
# merge the branch that carries the tag into the default branch and certify the
# result with CI. Idempotent: a second run on an already-synced tree does
# nothing.
#
#   sync-main-after-release.sh v0.10.1            # merge, push, dispatch CI
#   sync-main-after-release.sh v0.10.1 --dry-run  # print the plan only
#
# Why a direct push and not a PR merge: a PR opened or merged with GITHUB_TOKEN
# does not trigger workflows, so the merge commit would land on `main` without
# any run. The script therefore pushes the merge commit and then *dispatches*
# ci.yml on `main` (which does trigger), and waits for it: the job is green only
# when `main` is green.
#
# Author of the merge commit is the person who signed the tag (git tagger);
# the committer is the automation. No AI or bot attribution is added to the
# message.
set -euo pipefail

tag="${1:?usage: sync-main-after-release.sh <tag> [--dry-run]}"
dry_run=false
[ "${2:-}" = "--dry-run" ] && dry_run=true

repo="${GITHUB_REPOSITORY:-EQProxy/EQProxy}"
default="main"
version="${tag#v}"

log() { printf '==> %s\n' "$*" >&2; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

git rev-parse -q --verify "refs/tags/$tag" >/dev/null || fail "tag $tag not found"
sha="$(git rev-list -n1 "$tag")"
log "tag $tag -> $sha"

# 1. The branch that carries the tag. Usually the tag is cut on the release
#    branch tip, so `branches-where-head` answers. If the branch moved after
#    the tag, fall back to the branches that contain the commit.
branch="$(gh api "repos/$repo/commits/$sha/branches-where-head" \
    --jq '.[].name' | grep -vx "$default" | head -1 || true)"
if [ -z "$branch" ]; then
    branch="$(git for-each-ref --contains "$sha" --format='%(refname:lstrip=3)' \
        refs/remotes/origin | grep -vx "$default" | grep -E '^(release|harden)/' | head -1 || true)"
fi
if [ -z "$branch" ]; then
    log "no branch carries $tag; nothing to sync"
    exit 0
fi
log "release branch: $branch"

git fetch --quiet origin "$default" "$branch"

if git merge-base --is-ancestor "origin/$branch" "origin/$default"; then
    log "origin/$branch is already contained in origin/$default; nothing to sync"
    exit 0
fi
if git merge-base --is-ancestor "origin/$default" "origin/$branch"; then
    log "origin/$default is an ancestor of origin/$branch (fast-forward content)"
else
    log "the branches diverged; main will get a real merge commit"
fi

# 2. Merge on a throwaway local branch. A conflict is a hard stop: this script
#    never guesses a resolution, because a release must not publish an
#    unreviewed merge.
#    The identity must be set before `git merge`: even with --no-commit git
#    requires a committer, and the runners have none configured.
tagger_name="$(git for-each-ref "refs/tags/$tag" --format='%(taggername)')"
tagger_email="$(git for-each-ref "refs/tags/$tag" --format='%(taggeremail)' | tr -d '<>')"
GIT_AUTHOR_NAME="${tagger_name:-EQProxy release automation}"
GIT_AUTHOR_EMAIL="${tagger_email:-noreply@eqproxy.dev}"
GIT_COMMITTER_NAME="github-actions[bot]"
GIT_COMMITTER_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"
export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL

git checkout --quiet -B sync-main "origin/$default"
log "origin/$default = $(git rev-parse --short "origin/$default"), origin/$branch = $(git rev-parse --short "origin/$branch")"
if ! git merge --no-ff --no-commit "origin/$branch" >/tmp/sync-merge.log 2>&1; then
    printf 'merge of origin/%s into origin/%s failed:\n' "$branch" "$default" >&2
    cat /tmp/sync-merge.log >&2 || true
    unmerged="$(git diff --name-only --diff-filter=U)"
    git merge --abort >/dev/null 2>&1 || true
    if [ -n "$unmerged" ]; then
        printf 'conflicting files:\n%s\n' "$unmerged" >&2
        fail "resolve the conflict by hand and re-run the sync"
    fi
    fail "the merge did not start (see the log above); fix the cause and re-run"
fi

git commit --quiet -m "merge: sincroniza main con la release v$version" \
    -m "Publicada desde $branch en $sha. El commit lo firma quien cortó el tag; lo integra el flujo de release."

if $dry_run; then
    log "dry run: would push $(git rev-parse --short HEAD) to $default"
    git show --stat --oneline HEAD >&2
    exit 0
fi

# 3. Push. If main moved while the merge was being prepared, retry once with a
#    fresh fetch; the merge is recomputed, never forced.
for attempt in 1 2 3; do
    if git push origin "HEAD:$default" >/tmp/sync-push.log 2>&1; then
        break
    fi
    if [ "$attempt" = 3 ]; then
        cat /tmp/sync-push.log >&2
        fail "could not push the merge to $default"
    fi
    log "push rejected (main moved?); refetching and retrying ($attempt/3)"
    sleep 5
    git fetch --quiet origin "$default"
    git reset --quiet --hard "origin/$default"
    git merge --no-ff --no-commit "origin/$branch" >/dev/null 2>&1 ||
        fail "conflict on retry; resolve by hand"
    git commit --quiet -m "merge: sincroniza main con la release v$version"
done
merged="$(git rev-parse HEAD)"
log "pushed $merged to $default"

# 4. Certify main. GITHUB_TOKEN pushes do not trigger workflows, so the run is
#    dispatched explicitly and awaited: green job means green main.
gh workflow run ci.yml --ref "$default"
run_id=""
for _ in $(seq 1 30); do
    run_id="$(gh run list --workflow CI --branch "$default" --limit 10 \
        --json databaseId,headSha \
        --jq "[.[] | select(.headSha == \"$merged\")][0].databaseId // empty")"
    [ -n "$run_id" ] && break
    sleep 5
done
[ -n "$run_id" ] || fail "no CI run appeared for $default at $merged"
log "CI on $default: run $run_id"
gh run watch "$run_id" --exit-status ||
    fail "CI on $default FAILED (run $run_id); the merge is published, fix the tree and re-run"
log "main synchronized with v$version and CI run $run_id is green"
