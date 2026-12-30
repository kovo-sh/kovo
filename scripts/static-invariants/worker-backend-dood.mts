/**
 * Docker-out-of-Docker packaging security pins, static half of `tests/worker-backend-dood.test.ts` (the worker
 * backend behaviour stays a runtime test there): the image runs as `10001:10001` with a loopback health check and
 * provenance label; `.dockerignore` keeps secrets, VCS and lab trees out; compose fronts the Docker socket with a
 * least-privilege proxy that refuses `docker exec` (and the sandbox never builds an exec command); the publish and
 * release workflows keep attested multi-arch builds behind a gated release environment (`release-candidate` for a
 * prerelease, `release` for everything else).
 */
import { load } from 'js-yaml'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DOCKERFILE = 'Dockerfile'
const DOCKERIGNORE = '.dockerignore'
const COMPOSE = 'docker-compose.yml'
const PUBLISH = '.github/workflows/docker-publish.yml'
const RELEASE = '.github/workflows/release.yml'
const RESOLVE = 'scripts/release-resolve-candidate.sh'
const SANDBOX_FILES = ['worker-backend.ts', 'worker-backend-session.ts', 'worker-ipc.ts'].map(
  f => `src/server/runtime/sandbox/${f}`,
)
const IGNORED = [
  '.git',
  'node_modules',
  'build',
  'benchmarks',
  'local-lab',
  'plans',
  '*.sqlite*',
  '.env*',
]
/** The only accepted `environment` of the approval job: an unknown `is_prerelease` ends in the stricter `release`. */
const APPROVAL_ENVIRONMENT =
  "${{ needs.prepare.outputs.is_prerelease == 'true' && 'release-candidate' || 'release' }}"
const DOCKER_EXEC = /\[\s*(?:'container',\s*)?'exec'/

const MUST: ReadonlyArray<readonly [string, readonly RegExp[]]> = [
  [
    DOCKERFILE,
    [
      /FROM docker:27-cli AS docker-cli/,
      /npm ci --omit=dev/,
      /playwright-core install --only-shell --with-deps chromium/,
      /ARG KOVO_WORKER_IMAGE=ghcr\.io\/kovo-sh\/kovo-worker:latest/,
      /USER 10001:10001/,
      /http:\/\/127\.0\.0\.1:.*\/health/,
      /org\.opencontainers\.image\.source="https:\/\/github\.com\/kovo-sh\/kovo"/,
    ],
  ],
  [
    COMPOSE,
    [
      /tecnativa\/docker-socket-proxy:0\.3/,
      /LOG_LEVEL:\s*warning/,
      /KOVO_PUBLIC_ORIGIN:\s*"\$\{KOVO_PUBLIC_ORIGIN:-\}"/,
      /internal:\s*true/,
      /DOCKER_HOST:\s*tcp:\/\/docker-proxy:2375/,
      /KOVO_WORKER_AUTO_PULL:\s*"1"/,
      /kovo_data:/,
      /kovo_scratch:/,
    ],
  ],
  [
    PUBLISH,
    [
      /packages:\s*write/,
      /attestations:\s*write/,
      /platform:\s*linux\/amd64/,
      /platform:\s*linux\/arm64/,
      /actions\/attest-build-provenance@v2/,
      /scripts\/docker-smoke\.sh/,
      /workflow_call:/,
    ],
  ],
  [
    RELEASE,
    [
      /workflow_dispatch:/,
      /actions\/create-github-app-token@v2/,
      /RELEASE_APP_ID/,
      /RELEASE_APP_PRIVATE_KEY/,
      /permission-contents:\s*write/,
      /resolved="\$\(bash scripts\/release-resolve-candidate\.sh /,
      /uses:\s*\.\/\.github\/workflows\/docker-publish\.yml/,
      /needs:\s*\[prepare,\s*approve-and-tag\]/,
      /needs:\s*\[prepare,\s*approve-and-tag,\s*publish-containers,\s*promote-containers\]/,
    ],
  ],
  [RESOLVE, [/verify\.yml\/runs/, /git merge-base --is-ancestor/]],
]
const MUST_NOT: ReadonlyArray<readonly [string, readonly RegExp[]]> = [
  [PUBLISH, [/tags:\s*\['v\*'\]/, /github\.event_name\s*==\s*'workflow_call'/]],
]

const CLEAN = {
  [DOCKERFILE]: `FROM docker:27-cli AS docker-cli
RUN npm ci --omit=dev && npx playwright-core install --only-shell --with-deps chromium
ARG KOVO_WORKER_IMAGE=ghcr.io/kovo-sh/kovo-worker:latest
LABEL org.opencontainers.image.source="https://github.com/kovo-sh/kovo"
USER 10001:10001
HEALTHCHECK CMD curl -f http://127.0.0.1:3000/health
`,
  [DOCKERIGNORE]: `${IGNORED.join('\n')}\n`,
  [COMPOSE]: `services:
  docker-proxy:
    image: tecnativa/docker-socket-proxy:0.3
    environment:
      LOG_LEVEL: warning
      EXEC: "0"
  kovo:
    environment:
      KOVO_PUBLIC_ORIGIN: "\${KOVO_PUBLIC_ORIGIN:-}"
      DOCKER_HOST: tcp://docker-proxy:2375
      KOVO_WORKER_AUTO_PULL: "1"
networks:
  internal: true
volumes:
  kovo_data:
  kovo_scratch:
`,
  [PUBLISH]: `on:
  workflow_call:
permissions:
  packages: write
  attestations: write
jobs: { a: { platform: linux/amd64 }, b: { platform: linux/arm64 } }
steps: [actions/attest-build-provenance@v2, scripts/docker-smoke.sh]
`,
  [RELEASE]: `on:
  workflow_dispatch:
jobs:
  prepare:
    steps:
      - run: resolved="$(bash scripts/release-resolve-candidate.sh --ref main)"
  approve-and-tag:
    environment: ${APPROVAL_ENVIRONMENT}
    steps:
      - uses: actions/create-github-app-token@v2 # RELEASE_APP_ID RELEASE_APP_PRIVATE_KEY permission-contents: write
  publish-containers:
    needs: [prepare, approve-and-tag]
    uses: ./.github/workflows/docker-publish.yml
  publish-release:
    needs: [prepare, approve-and-tag, publish-containers, promote-containers]
`,
  [RESOLVE]: 'gh api verify.yml/runs && git merge-base --is-ancestor\n',
  ...Object.fromEntries(SANDBOX_FILES.map(f => [f, "const args = ['container', 'run', image]\n"])),
}

/** The approval job's own `environment`, parsed: a comment or another job never stands in for it. */
function approvalEnvironment(workflow: string): unknown {
  const parsed = load(workflow) as {
    jobs?: Record<string, { environment?: unknown } | null>
  } | null
  return parsed?.jobs?.['approve-and-tag']?.environment
}

export const invariant: RepoInvariant = {
  id: 'worker-backend-dood',
  description:
    'Dockerfile / .dockerignore / compose / publish + release workflows keep the DooD security invariants',
  check(ctx) {
    const out: string[] = []
    for (const [file, patterns] of MUST) {
      const text = ctx.read(file)
      for (const re of patterns) if (!re.test(text)) out.push(`${file} must match ${re}`)
    }
    for (const [file, patterns] of MUST_NOT) {
      const text = ctx.read(file)
      for (const re of patterns) if (re.test(text)) out.push(`${file} must not match ${re}`)
    }
    const environment = approvalEnvironment(ctx.read(RELEASE))
    if (environment !== APPROVAL_ENVIRONMENT)
      out.push(
        `${RELEASE}: approve-and-tag must have environment ${APPROVAL_ENVIRONMENT}, not ${JSON.stringify(environment)}`,
      )
    // Whole-line match: a longer entry (`.github`, `build-cache`) or a comment never stands in for a required one.
    const ignore = new Set(
      ctx
        .read(DOCKERIGNORE)
        .split(/\r?\n/)
        .map(line => line.trim()),
    )
    for (const entry of IGNORED)
      if (!ignore.has(entry)) out.push(`${DOCKERIGNORE} is missing ${entry}`)
    // Least privilege: the socket proxy refuses `docker exec` (HTTP 403), and the worker backend never needs it
    // (session IPC via the /kovo-ipc mount, in-band scratch reset).
    const proxy =
      /\n {2}docker-proxy:\n([\s\S]*?)\n {2}[a-z][\w-]*:\n/.exec(ctx.read(COMPOSE))?.[1] ?? ''
    if (!/\n\s+EXEC:\s*"0"/.test(proxy)) out.push(`${COMPOSE}: docker-proxy must keep EXEC: "0"`)
    if (/\n\s+EXEC:\s*"?1"?/.test(proxy))
      out.push(`${COMPOSE}: docker-proxy must never enable EXEC`)
    for (const file of SANDBOX_FILES)
      if (DOCKER_EXEC.test(ctx.read(file))) out.push(`${file} must not build a docker exec command`)
    return out
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [DOCKERIGNORE]: CLEAN[DOCKERIGNORE].replace('.git\n', '.github\n'),
      [COMPOSE]: CLEAN[COMPOSE].replace('EXEC: "0"', 'EXEC: "1"'),
      [RELEASE]: CLEAN[RELEASE].replace(APPROVAL_ENVIRONMENT, 'release-candidate'),
      [SANDBOX_FILES[1]!]: "const args = ['exec', name, 'sh']\n",
    },
  },
}
