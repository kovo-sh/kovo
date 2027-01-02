#!/usr/bin/env bash
# Everything a release checks about @kovo-sh/cli before `npm publish`. Shared by release.yml (`publish-cli`) and
# release-rehearsal.yml (`cli-rehearsal`), so the rehearsal cannot drift from the release. Publishes nothing.
#
# It stamps the version and the commit of this checkout (`releaseCommit`) into packages/cli/package.json, as the release does. A final
# release reuses the images of its last prerelease, so the CLI tells its own server from an earlier prerelease's by that commit.
#
# Usage: RELEASE_TAG=v0.8.0 IS_PRERELEASE=false PUBLISH_LATEST=true MINOR_TAG=0.8 bash scripts/release-cli-verify.sh --suite <test file>
#   --suite <file>    required: the CLI contract suite to run first with `node --test` (no installed packages)
#   --rehearse-pack   also run `npm pack`, install the tarball into an empty directory and start the installed CLI
#
# Outputs (to $GITHUB_OUTPUT when set, else stdout): version_no_v, dist_tag.
set -euo pipefail

usage() {
  echo "release-cli-verify: $*" >&2
  exit 2
}
rehearse_pack="false" suite=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --suite)
      [[ $# -ge 2 ]] || usage "--suite requires a value"
      suite="$2"
      shift 2
      ;;
    --rehearse-pack) rehearse_pack="true"; shift ;;
    *) usage "unknown argument: $1" ;;
  esac
done
[[ -n "$suite" ]] || usage "--suite is required"
: "${RELEASE_TAG:?}" "${IS_PRERELEASE:?}" "${PUBLISH_LATEST:?}"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

VERSION_NO_V="${RELEASE_TAG#v}"
if [[ "$RELEASE_TAG" != v* || ! "$VERSION_NO_V" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "::error::Release tag '${RELEASE_TAG}' is not a v-prefixed semver."
  exit 1
fi
if [[ "$IS_PRERELEASE" == "true" ]]; then
  NPM_DIST_TAG="next"
elif [[ "$PUBLISH_LATEST" == "true" ]]; then
  NPM_DIST_TAG="latest"
else
  # Maintenance release that must not move `latest` (dist-tags may not parse as semver ranges).
  NPM_DIST_TAG="release-${MINOR_TAG:?}"
fi

echo "== Test @kovo-sh/cli (hermetic, zero-dep, asset parity)"
node --test "$suite"

echo "== Stamp ${VERSION_NO_V} and verify image pins + package hygiene"
npm_version="$(npm --version)"
if ! node -e 'const [a,b,c]=process.argv[1].split(".").map(Number);process.exit(a>11||(a===11&&(b>5||(b===5&&c>=1)))?0:1)' "$npm_version"; then
  echo "::error::npm ${npm_version} is too old for OIDC Trusted Publishing (need >= 11.5.1)."
  exit 1
fi
(cd packages/cli && npm version "$VERSION_NO_V" --no-git-tag-version --allow-same-version >/dev/null)
RELEASE_COMMIT="$(git rev-parse HEAD)"
# Not `npm pkg set`, which also takes the empty `dependencies` out.
node -e 'const fs=require("node:fs"),f="packages/cli/package.json",pkg=JSON.parse(fs.readFileSync(f,"utf8"))
fs.writeFileSync(f,JSON.stringify({...pkg,releaseCommit:process.argv[1]},null,2)+"\n")' "$RELEASE_COMMIT"
RELEASE_TAG="$RELEASE_TAG" RELEASE_COMMIT="$RELEASE_COMMIT" node --input-type=module -e '
  import { readFileSync } from "node:fs"
  const { CLI_VERSION, DEFAULT_IMAGE_TAG, DEFAULT_KOVO_IMAGE, DEFAULT_WORKER_IMAGE, PACKAGE_COMMIT } = await import("./packages/cli/src/version.mjs")
  const pkg = JSON.parse(readFileSync("packages/cli/package.json", "utf8"))
  const tag = process.env.RELEASE_TAG
  const fail = msg => { console.error(`::error::${msg}`); process.exit(1) }
  if (DEFAULT_IMAGE_TAG !== tag) fail(`DEFAULT_IMAGE_TAG ${DEFAULT_IMAGE_TAG} !== ${tag}`)
  if (CLI_VERSION !== pkg.version) fail("CLI_VERSION drifted from package.json")
  const { RELEASE_COMMIT } = process.env
  if (PACKAGE_COMMIT.kind !== "recorded") fail("package.json has no releaseCommit")
  if (PACKAGE_COMMIT.commit !== RELEASE_COMMIT) fail(`releaseCommit ${PACKAGE_COMMIT.commit} is not the checkout ${RELEASE_COMMIT}`)
  if (DEFAULT_KOVO_IMAGE !== `ghcr.io/kovo-sh/kovo:${tag}`) fail("kovo image pin drifted")
  if (DEFAULT_WORKER_IMAGE !== `ghcr.io/kovo-sh/kovo-worker:${tag}`) fail("kovo-worker image pin drifted")
  for (const key of ["dependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies"]) {
    const v = pkg[key]
    if (v !== undefined && Object.keys(v).length !== 0) fail(`@kovo-sh/cli must have zero ${key}`)
  }
  const lifecycle = ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "prepack", "postpack", "publish", "postpublish"]
  const bad = lifecycle.filter(s => pkg.scripts?.[s] !== undefined)
  if (bad.length) fail(`@kovo-sh/cli must have no lifecycle scripts (found ${bad.join(", ")})`)
  if (pkg.publishConfig?.provenance !== true || pkg.publishConfig?.access !== "public") fail("publishConfig must be { access: public, provenance: true }")
'
cmp docker-compose.yml packages/cli/assets/docker-compose.yml
cmp docker/chromium-seccomp.json packages/cli/assets/chromium-seccomp.json

echo "== Put the guide's pages into the package and verify npm pack contents"
node scripts/cli-package-contents.mts --write-guide

if [[ "$rehearse_pack" == "true" ]]; then
  echo "== Pack, install into an empty directory and start the installed CLI"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mkdir "$work/pack" "$work/app" "$work/home"
  (cd packages/cli && npm pack --ignore-scripts --no-update-notifier --pack-destination "$work/pack" >/dev/null)
  tarballs=("$work"/pack/*.tgz)
  if [[ "${#tarballs[@]}" -ne 1 || ! -f "${tarballs[0]}" ]]; then
    echo "::error::npm pack did not produce exactly one tarball."
    exit 1
  fi
  (cd "$work/app" && npm install --ignore-scripts --no-audit --no-fund --no-update-notifier "${tarballs[0]}")
  kovo() { (cd "$work/app" && HOME="$work/home" ./node_modules/.bin/kovo "$@"); }
  installed="$(kovo --version)"
  if [[ "$installed" != "$VERSION_NO_V" ]]; then
    echo "::error::The installed CLI reports version '${installed}', expected '${VERSION_NO_V}'."
    exit 1
  fi
  help="$(kovo --help)"
  if [[ "$help" != *"Usage: kovo <command>"* ]]; then
    echo "::error::The installed CLI printed no usage for --help."
    exit 1
  fi
  if [[ "$(kovo guide)" != *"$(cat docs/llms-install/guide.md)" ]]; then
    echo "::error::The installed CLI does not print docs/llms-install/guide.md for \`kovo guide\`."
    exit 1
  fi
  echo "Installed @kovo-sh/cli@${installed} from its tarball; --version, --help and guide work."
fi

printf 'version_no_v=%s\ndist_tag=%s\n' "$VERSION_NO_V" "$NPM_DIST_TAG" >> "${GITHUB_OUTPUT:-/dev/stdout}"
