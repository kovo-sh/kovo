/**
 * The daily release rehearsal: `.github/workflows/release-rehearsal.yml` can only read, and it runs the same files as
 * `release.yml`, so neither can drift from the other. The two shared scripts run here for real:
 * scripts/release-cli-verify.sh on a copy of the package, scripts/release-resolve-candidate.sh on a local git remote
 * with a `gh` that answers from a file. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { load } from 'js-yaml'

const ROOT = resolve(import.meta.dirname, '..')
const REHEARSAL = '.github/workflows/release-rehearsal.yml'
const ACTION = './.github/actions/build-and-smoke'
const CLI_VERIFY = 'scripts/release-cli-verify.sh'
const SUITE = 'tests/kovo-cli.test.ts'
const RESOLVE = 'scripts/release-resolve-candidate.sh'

type Step = { uses?: string; run?: string; with?: Record<string, unknown> }
type Job = {
  uses?: string
  steps?: Step[]
  permissions?: Record<string, string>
  environment?: unknown
  strategy?: { matrix: { include: { arch: string; runner: string }[] } }
  'runs-on'?: string
}
type Workflow = {
  on: Record<string, any>
  permissions: Record<string, string>
  concurrency: Record<string, unknown>
  jobs: Record<string, Job>
}

const read = (path: string): string => readFileSync(join(ROOT, path), 'utf8')
const workflow = (path: string): Workflow => load(read(path)) as Workflow
const steps = (job: Job | undefined): Step[] => job?.steps ?? []
const runs = (job: Job | undefined): string =>
  steps(job)
    .map(step => step.run ?? '')
    .join('\n')
const usesAction = (job: Job | undefined): Step[] => steps(job).filter(step => step.uses === ACTION)

/** Without a git hook's variables, and without the test runner's, which would mute a nested `node --test`. */
const ENV: NodeJS.ProcessEnv = {
  ...Object.fromEntries(
    Object.entries(process.env).filter(
      ([name]) => !/^(?:GIT_|GITHUB_|NODE_TEST_CONTEXT$)/.test(name),
    ),
  ),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t.local', ...args], {
    cwd,
    env: ENV,
    encoding: 'utf8',
    stdio: 'pipe',
  }).trim()

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rehearsal-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// --- Workflow contracts ---------------------------------------------------------------------------

test('the rehearsal can only read: no write permission, secret, environment, tag, push or publish', () => {
  const rehearsal = workflow(REHEARSAL)
  assert.deepEqual(rehearsal.permissions, { contents: 'read', actions: 'read' })
  for (const [name, job] of Object.entries(rehearsal.jobs)) {
    assert.equal(job.environment, undefined, name)
    for (const [scope, access] of Object.entries(job.permissions ?? {})) {
      assert.ok(scope in rehearsal.permissions && access === 'read', `${name}: ${scope}: ${access}`)
    }
  }
  const code = read(REHEARSAL).replace(/^\s*#.*$/gm, '')
  for (const banned of [
    /:\s*write\b/,
    /write-all/,
    /\bsecrets\b/,
    /id-token/,
    /environment:/,
    /npm publish/,
    /git (?:tag|push)/,
    /gh release/,
    /login-action/,
    /docker (?:push|login)/,
    /docker-publish\.yml/,
  ])
    assert.doesNotMatch(code, banned)
})

test('the rehearsal runs daily or by hand on a ref, and no landing cancels it', () => {
  const { on, concurrency } = workflow(REHEARSAL)
  assert.deepEqual(Object.keys(on).toSorted(), ['schedule', 'workflow_dispatch'])
  assert.deepEqual(on.schedule, [{ cron: '17 6 * * *' }])
  assert.equal(on.workflow_dispatch.inputs.ref.required, false)
  assert.deepEqual(concurrency, { group: 'release-rehearsal', 'cancel-in-progress': false })
})

test('the rehearsal and the release run the same files', () => {
  const rehearsal = workflow(REHEARSAL).jobs
  const release = workflow('.github/workflows/release.yml').jobs
  const candidate = workflow('.github/workflows/candidate-smoke.yml').jobs['candidate-smoke']

  const smoke = rehearsal.smoke
  assert.deepEqual(smoke?.strategy?.matrix.include, [
    { arch: 'amd64', runner: 'ubuntu-24.04' },
    { arch: 'arm64', runner: 'ubuntu-24.04-arm' },
  ])
  assert.equal(smoke?.['runs-on'], '${{ matrix.runner }}')
  assert.deepEqual(
    usesAction(smoke).map(step => step.with),
    [{ arch: '${{ matrix.arch }}' }],
  )
  for (const job of [release['candidate-smoke'], candidate]) {
    assert.deepEqual(
      usesAction(job).map(step => step.with),
      [{ arch: 'amd64' }],
    )
    assert.doesNotMatch(runs(job), /docker-(?:prod-)?smoke\.sh/, 'no copy beside the action')
    assert.ok(!steps(job).some(step => step.uses?.startsWith('docker/')))
  }

  for (const job of [rehearsal.prepare, release.prepare]) {
    assert.ok(runs(job).includes(`resolved="$(bash ${RESOLVE} `))
    assert.match(runs(job), /^node scripts\/check-release-quarantine\.mts --ref "\$RELEASE_SHA"$/m)
    assert.doesNotMatch(runs(job), /gh api/, 'no copy beside the script')
  }
  const cliRuns = (job: Job | undefined) =>
    steps(job)
      .filter(step => step.run?.includes(CLI_VERIFY))
      .map(step => step.run)
  assert.deepEqual(cliRuns(rehearsal['cli-rehearsal']), [
    `bash ${CLI_VERIFY} --suite ${SUITE} --rehearse-pack`,
  ])
  assert.deepEqual(cliRuns(release['publish-cli']), [`bash ${CLI_VERIFY} --suite ${SUITE}`])
  assert.doesNotMatch(runs(release['publish-cli']), /node --test|publishConfig|\bcmp /)
  assert.equal(rehearsal['idp-shape-drift']?.uses, release['idp-shape-drift']?.uses)
})

test('the shared action builds both images locally, pushes nothing and runs both smoke tests', () => {
  const text = read(`${ACTION}/action.yml`)
  const { runs: composite } = load(text) as { runs: { using: string; steps: Step[] } }
  assert.equal(composite.using, 'composite')
  const builds = composite.steps.filter(step => step.uses?.startsWith('docker/build-push-action@'))
  assert.deepEqual(
    builds.map(step => step.with?.tags),
    ['kovo-worker:release-candidate', 'kovo:release-candidate'],
  )
  for (const { with: input } of builds) {
    assert.equal(input?.push, false)
    assert.equal(input?.load, true)
    assert.equal(input?.platforms, 'linux/${{ inputs.arch }}')
  }
  const all = composite.steps.map(step => step.run ?? '').join('\n')
  assert.match(all, /bash scripts\/docker-smoke\.sh/)
  assert.match(
    all,
    /bash scripts\/docker-prod-smoke\.sh .*--worker-image kovo-worker:release-candidate/,
  )
  assert.match(all, /apparmor_restrict_unprivileged_userns=0/)
  assert.doesNotMatch(text, /login-action|POSTHOG|secrets\.[A-Z]|cache-to/)
})

// --- scripts/release-cli-verify.sh ----------------------------------------------------------------

/** A repository of its own with what the script reads, as the working tree has it. */
function packageCopy(t: TestContext): string {
  const root = tempDir(t)
  const paths = ['packages/cli', 'docs/llms-install', 'docker', 'docker-compose.yml', 'LICENSE']
  const files = git(ROOT, 'ls-files', '-z', ...paths)
    .split('\0')
    .filter(Boolean)
  const own = [CLI_VERIFY, 'scripts/cli-package-contents.mts', SUITE]
  for (const path of [...files, ...own]) {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    cpSync(join(ROOT, path), join(root, path))
  }
  // The CLI's tests read the server's sources.
  symlinkSync(join(ROOT, 'src'), join(root, 'src'))
  git(root, 'init', '-q')
  git(root, 'add', '--all', '--force')
  git(root, 'commit', '-qm', 'package')
  return root
}

function verifyCli(root: string) {
  const output = join(root, 'github-output')
  const done = spawnSync('bash', [join(root, CLI_VERIFY), '--suite', SUITE, '--rehearse-pack'], {
    env: {
      ...ENV,
      RELEASE_TAG: 'v99.0.1-rc.0',
      IS_PRERELEASE: 'true',
      PUBLISH_LATEST: 'false',
      MINOR_TAG: '',
      GITHUB_OUTPUT: output,
    },
    encoding: 'utf8',
  })
  return { code: done.status, text: `${done.stdout}\n${done.stderr}`, output }
}

test('the CLI rehearsal passes on this package, installs its tarball, and fails on an unexpected file', t => {
  const root = packageCopy(t)
  const good = verifyCli(root)
  assert.equal(good.code, 0, good.text)
  assert.match(
    good.text,
    /Installed @kovo-sh\/cli@99\.0\.1-rc\.0 from its tarball; --version, --help and guide work/,
  )
  assert.equal(readFileSync(good.output, 'utf8'), 'version_no_v=99.0.1-rc.0\ndist_tag=next\n')

  rmSync(good.output)
  writeFileSync(join(root, 'packages/cli/src/debug-notes.txt'), 'stray\n')
  const bad = verifyCli(root)
  assert.equal(bad.code, 1, bad.text)
  assert.match(bad.text, /::error::@kovo-sh\/cli: src\/debug-notes\.txt would ship/)
  assert.doesNotMatch(bad.text, /== Pack, install/, 'it stops before packing')
  assert.throws(() => readFileSync(bad.output), /ENOENT/, 'a refused package yields no outputs')
})

// --- scripts/release-resolve-candidate.sh ---------------------------------------------------------

type Run = {
  head_sha: string
  head_branch: string
  status: string
  conclusion: string
  html_url: string
}
const run = (sha: string, conclusion = 'success', branch = 'main'): Run => ({
  ...{ head_sha: sha, head_branch: branch, status: 'completed', conclusion },
  html_url: `https://ci.test/${sha}`,
})

/** A clone of a local remote with four main commits, tags v0.0.6 + v0.0.7-rc.1 and one unmerged branch. */
function releaseRepo(t: TestContext) {
  const dir = tempDir(t)
  const origin = join(dir, 'origin')
  mkdirSync(origin)
  git(origin, 'init', '-q', '-b', 'main')
  const commit = (message: string): string => {
    git(origin, 'commit', '-q', '--allow-empty', '-m', message)
    return git(origin, 'rev-parse', 'HEAD')
  }
  const main = ['one', 'two', 'three', 'four'].map(commit)
  git(origin, 'tag', 'v0.0.6', main[0]!)
  git(origin, 'tag', 'v0.0.7-rc.1', main[1]!)
  git(origin, 'checkout', '-q', '-b', 'side')
  const side = commit('side')
  git(origin, 'checkout', '-q', 'main')
  const clone = join(dir, 'clone')
  git(dir, 'clone', '-q', origin, clone)

  // `gh api <path>` answers with the workflow's recorded runs; like GitHub, it honors `head_sha`.
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const shim = `#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == api && "$2" == repos/o/r/actions/workflows/* ]] || exit 64
name="\${2#*workflows/}"; name="\${name%%/*}"
sha="$(sed -nE 's/.*[?&]head_sha=([0-9a-f]+).*/\\1/p' <<<"$2")"
jq --arg sha "$sha" '{workflow_runs: map(select($sha == "" or .head_sha == $sha))}' "${dir}/$name.json"
`
  writeFileSync(join(bin, 'gh'), shim, { mode: 0o755 })
  const resolveCandidate = (green: { verify: Run[]; smoke: Run[] }, ...args: string[]) => {
    writeFileSync(join(dir, 'verify.yml.json'), JSON.stringify(green.verify))
    writeFileSync(join(dir, 'candidate-smoke.yml.json'), JSON.stringify(green.smoke))
    const done = spawnSync('bash', [join(ROOT, RESOLVE), ...args], {
      cwd: clone,
      env: { ...ENV, PATH: `${bin}${delimiter}${ENV.PATH}`, GITHUB_REPOSITORY: 'o/r' },
      encoding: 'utf8',
    })
    const out = Object.fromEntries(
      done.stdout
        .split('\n')
        .filter(Boolean)
        .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
    )
    return { code: done.status, out, stdout: done.stdout, stderr: done.stderr }
  }
  return { main, side, resolveCandidate }
}

test('the scheduled rehearsal takes the newest main commit that is green on both workflows', t => {
  const { main, side, resolveCandidate } = releaseRepo(t)
  const [one, two, three, four] = main as [string, string, string, string]
  const green = {
    verify: [run(four), run(one), run(two), run(three, 'failure'), run(side)],
    smoke: [
      run(three),
      run(one),
      run(two),
      run(four, 'cancelled'),
      run(four, 'success', 'side'),
      run(side),
    ],
  }
  const picked = resolveCandidate(green, '--next-rc', '--newest-green')
  assert.equal(picked.code, 0, picked.stderr)
  assert.deepEqual(picked.out, {
    version: 'v0.0.8-rc.0',
    sha: two,
    short_sha: two.slice(0, 7),
    is_prerelease: 'true',
    minor_tag: '',
    promote_mode: 'false',
    promote_from: '',
    verify_url: `https://ci.test/${two}`,
    candidate_smoke_passed: 'true',
    candidate_smoke_url: `https://ci.test/${two}`,
  })
  const none = resolveCandidate({ ...green, smoke: [] }, '--next-rc', '--newest-green')
  assert.deepEqual([none.code, none.stdout], [1, ''])
  assert.match(none.stderr, /::error::No recent origin\/main commit is green on both/)
})

test('a release or a chosen ref must be on main, green on Verify Kovo and carry a new version', t => {
  const { main, side, resolveCandidate } = releaseRepo(t)
  const [, two, , four] = main as [string, string, string, string]
  const green = { verify: [run(four), run(two), run(side)], smoke: [] }

  const release = resolveCandidate(green, '--version', ' v0.1.0 ', '--ref', 'main')
  assert.equal(release.code, 0, release.stderr)
  const { version, sha, minor_tag, is_prerelease, candidate_smoke_passed } = release.out
  assert.deepEqual(
    [version, sha, minor_tag, is_prerelease, candidate_smoke_passed],
    ['v0.1.0', four, '0.1', 'false', 'false'],
  )
  const promoted = resolveCandidate(
    green,
    ...['--version', 'v0.0.7', '--ref', 'main', '--promote-from', 'v0.0.7-rc.1'],
  )
  assert.deepEqual(
    [promoted.code, promoted.out.sha, promoted.out.promote_mode, promoted.out.promote_from],
    [0, two, 'true', 'v0.0.7-rc.1'],
    promoted.stderr,
  )

  const refused: [RegExp, ...string[]][] = [
    [/is not an ancestor of origin\/main/, '--next-rc', '--ref', 'side'],
    [/Unable to resolve ref 'nowhere'/, '--next-rc', '--ref', 'nowhere'],
    [/No successful 'Verify Kovo'/, '--next-rc', '--ref', main[2]!],
    [/Tag 'v0\.0\.6' already exists/, '--version', 'v0.0.6', '--ref', 'main'],
    [/Invalid version '0\.1\.0'/, '--version', '0.1.0', '--ref', 'main'],
    [
      /must be a prerelease of 'v0\.1\.0'/,
      ...['--version', 'v0.1.0', '--ref', 'main', '--promote-from', 'v0.0.7-rc.1'],
    ],
  ]
  for (const [why, ...args] of refused) {
    const { code, stdout, stderr } = resolveCandidate(green, ...args)
    assert.deepEqual([code, stdout], [1, ''], args.join(' '))
    assert.match(stderr, why)
  }
})
