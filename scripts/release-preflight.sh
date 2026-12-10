#!/usr/bin/env bash
set -euo pipefail

# Single source of truth for release checks (ADR-0011). release.yml and
# release-dry-run.yml both call this script, so a release PR can no longer pass
# the dry-run while its tag is later rejected (the burned v0.1.5 tag).
#
# Usage:
#   scripts/release-preflight.sh --pre-tag vX.Y.Z     # locally, before `git tag`
#   scripts/release-preflight.sh --verify-tag vX.Y.Z  # release.yml, tag pushed
#   scripts/release-preflight.sh --pr                 # release-dry-run.yml
#
# On success prints the bare version (X.Y.Z) on stdout; diagnostics go to stderr.

die() {
    echo "ERROR: $*" >&2
    exit 1
}

usage() {
    die "usage: $0 --pre-tag vX.Y.Z | --verify-tag vX.Y.Z | --pr"
}

workspace_version() {
    awk '
        /^\[workspace\.package\]/ { in_ws = 1; next }
        /^\[/ { in_ws = 0 }
        in_ws && /^version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"|".*/, "")
            print
            exit
        }
    ' Cargo.toml
}

remote_tag_exists() {
    [[ -n "$(git ls-remote --tags origin "refs/tags/$1")" ]]
}

# Every internal `synvak-*` dependency must require exactly the released
# version, or crates.io would resolve the published binary against an older
# library.
check_internal_deps() {
    local version="$1" file line dep_version found=0
    for file in crates/*/Cargo.toml; do
        while IFS= read -r line; do
            found=1
            dep_version=$(sed -E 's/.*version[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/' <<<"$line")
            if [[ "$dep_version" != "$version" ]]; then
                die "$file: '$line' does not require version $version"
            fi
        done < <(grep -E '^synvak[-a-z]*[[:space:]]*=' "$file" || true)
    done
    [[ "$found" -eq 1 ]] || die "no internal synvak-* dependencies found in crates/*/Cargo.toml"
}

# The section for `version` must exist and hold at least one line that is
# neither blank nor a heading: release notes come from it.
check_changelog_section() {
    local version="$1"
    if ! awk -v ver="$version" '
        index($0, "## [" ver "]") == 1 { in_section = 1; next }
        in_section && index($0, "## [") == 1 { exit }
        in_section && NF > 0 && !/^#/ { found = 1 }
        END { exit found ? 0 : 1 }
    ' CHANGELOG.md; then
        die "CHANGELOG.md has no non-empty '## [$version]' section"
    fi
}

# release.yml publishes only if the FIRST `## [` heading is the version: an
# empty `## [Unreleased]` above it is what burned v0.1.5.
check_changelog_top() {
    local version="$1" top
    top=$(awk '/^## \[/ { sub(/^## \[/, ""); sub(/\].*/, ""); print; exit }' CHANGELOG.md)
    if [[ "$top" != "$version" ]]; then
        die "first CHANGELOG.md heading is '## [$top]', expected '## [$version]'"
    fi
}

parse_tag() {
    if [[ ! "$1" =~ ^v([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$ ]]; then
        die "tag '$1' does not match SemVer vX.Y.Z"
    fi
    echo "${BASH_REMATCH[1]}"
}

mode="${1:-}"
case "$mode" in
    --pre-tag | --verify-tag)
        [[ $# -eq 2 ]] || usage
        tag="$2"
        version=$(parse_tag "$tag")
        ;;
    --pr)
        [[ $# -eq 1 ]] || usage
        version=$(workspace_version)
        [[ -n "$version" ]] || die "no [workspace.package] version in Cargo.toml"
        tag="v$version"
        parse_tag "$tag" >/dev/null
        ;;
    *)
        usage
        ;;
esac

cargo_version=$(workspace_version)
if [[ "$cargo_version" != "$version" ]]; then
    die "Cargo.toml workspace version ($cargo_version) != $version"
fi
check_internal_deps "$version"
check_changelog_section "$version"

case "$mode" in
    --pre-tag)
        [[ -z "$(git status --porcelain)" ]] || die "working tree is not clean"
        git fetch --quiet origin main
        if [[ "$(git rev-parse HEAD)" != "$(git rev-parse origin/main)" ]]; then
            die "HEAD is not origin/main; check out the merged main commit before tagging"
        fi
        if git rev-parse --quiet --verify "refs/tags/$tag" >/dev/null || remote_tag_exists "$tag"; then
            die "tag $tag already exists; release tags are immutable, bump the version"
        fi
        check_changelog_top "$version"
        ;;
    --verify-tag)
        git fetch --quiet origin main
        if ! git merge-base --is-ancestor HEAD origin/main; then
            die "tagged commit $(git rev-parse HEAD) is not an ancestor of origin/main"
        fi
        check_changelog_top "$version"
        ;;
    --pr)
        # Only a release PR (version not yet tagged) must have its section on
        # top; ordinary PRs may keep an `Unreleased` section above it.
        if remote_tag_exists "$tag"; then
            echo "note: $tag already exists, not a release PR; skipping top-heading check" >&2
        else
            check_changelog_top "$version"
        fi
        ;;
esac

echo "release preflight OK: $tag" >&2
echo "$version"
