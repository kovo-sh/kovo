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

type Step = { name?: string; uses?: string; run?: string; with?: Record<string, unknown> }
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

function verifyCli(root: string, suite = SUITE) {
  const output = join(root, 'github-output')
  const done = spawnSync('bash', [join(root, CLI_VERIFY), '--suite', suite, '--rehearse-pack'], {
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

test('the CLI rehearsal passes on this package, stamps its commit, installs its tarball, and fails on an unexpected file or stamp', t => {
  const root = packageCopy(t)
  const good = verifyCli(root)
  assert.equal(good.code, 0, good.text)
  assert.match(
    good.text,
    /Installed @kovo-sh\/cli@99\.0\.1-rc\.0 from its tarball; --version, --help and guide work/,
  )
  assert.equal(readFileSync(good.output, 'utf8'), 'version_no_v=99.0.1-rc.0\ndist_tag=next\n')
  // release.yml holds the version once more before it publishes.
  const hold = steps(workflow('.github/workflows/release.yml').jobs['publish-cli'])
    .map(step => step.run ?? '')
    .find(run => run.startsWith('npm version '))
  const env = { ...ENV, VERSION_NO_V: '99.0.1-rc.0' }
  execFileSync('bash', ['-ec', hold!], { cwd: join(root, 'packages/cli'), env, stdio: 'pipe' })
  const { releaseCommit } = JSON.parse(
    readFileSync(join(root, 'packages/cli/package.json'), 'utf8'),
  )
  assert.equal(releaseCommit, git(root, 'rev-parse', 'HEAD'))

  rmSync(good.output)
  writeFileSync(join(root, 'packages/cli/src/debug-notes.txt'), 'stray\n')
  const bad = verifyCli(root)
  assert.equal(bad.code, 1, bad.text)
  assert.match(bad.text, /::error::@kovo-sh\/cli: src\/debug-notes\.txt would ship/)
  assert.doesNotMatch(bad.text, /== Pack, install/, 'it stops before packing')
  assert.throws(() => readFileSync(bad.output), /ENOENT/, 'a refused package yields no outputs')

  // A stamp that is lost, or names another commit. The suite passed above.
  writeFileSync(join(root, 'none.test.mjs'), '')
  const script = readFileSync(join(root, CLI_VERIFY), 'utf8')
  const stamp = 'releaseCommit:process.argv[1]'
  assert.equal(script.split(stamp).length, 2)
  for (const [stamped, why] of [
    ['releaseCommit:undefined', /::error::package\.json has no releaseCommit/],
    [`releaseCommit:"${'0'.repeat(40)}"`, /::error::releaseCommit 0{40} is not the checkout/],
  ] as const) {
    writeFileSync(join(root, CLI_VERIFY), script.replace(stamp, stamped))
    const refused = verifyCli(root, 'none.test.mjs')
    assert.equal(refused.code, 1, refused.text)
    assert.match(refused.text, why)
  }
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

/** A clone of a local remote with four main commits, tags v0.0.6 + v0.0.7-rc.1 and one unmerged branch.
 * `release/v0.0` leaves main at commit two with tag v0.0.7-rc.2 on its first commit and one more commit after it. */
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
  git(origin, 'checkout', '-q', '-b', 'release/v0.0', main[1]!)
  const release = ['fix one', 'fix two'].map(commit)
  git(origin, 'tag', 'v0.0.7-rc.2', release[0]!)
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
  return { main, side, release, origin, clone, resolveCandidate }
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

test('a release/v* commit is releasable once Verify Kovo is green on it, and any other branch is refused', t => {
  const { side, release, clone, resolveCandidate } = releaseRepo(t)
  const [rc, tip] = release as [string, string]
  // A clone that tracks only main still learns about the release branches.
  git(clone, 'config', 'remote.origin.fetch', '+refs/heads/main:refs/remotes/origin/main')
  git(clone, 'update-ref', '-d', 'refs/remotes/origin/release/v0.0')
  const green = { verify: [run(rc, 'success', 'release/v0.0'), run(side)], smoke: [] as Run[] }

  for (const ref of ['release/v0.0', tip]) {
    const red = resolveCandidate(green, '--version', 'v0.0.7-rc.3', '--ref', ref)
    assert.deepEqual([red.code, red.stdout], [1, ''], ref)
    assert.match(red.stderr, /No successful 'Verify Kovo'/)
  }
  const verify = [...green.verify, run(tip, 'success', 'release/v0.0')]
  const smokeOn = (branch: string) => ({ verify, smoke: [run(tip, 'success', branch)] })
  for (const [branch, reused] of [
    ['release/v0.0', 'true'],
    ['main', 'true'],
    ['side', 'false'],
    ['agents/release/v0.0', 'false'],
    ['release/v0.0/agent', 'false'],
  ] as const) {
    const args = ['--version', 'v0.0.7-rc.3', '--ref', 'release/v0.0']
    const { code, out, stderr } = resolveCandidate(smokeOn(branch), ...args)
    assert.deepEqual([code, out.sha, out.candidate_smoke_passed], [0, tip, reused], stderr)
  }

  for (const ref of ['side', side]) {
    const refused = resolveCandidate(green, '--version', 'v0.0.7-rc.3', '--ref', ref)
    assert.deepEqual([refused.code, refused.stdout], [1, ''], ref)
    assert.match(refused.stderr, /not an ancestor of origin\/main or of any origin\/release\/v\*/)
  }
})

test('a commit that holds a kernel change whose review is still open is refused, on main and on a release branch', t => {
  const { origin, resolveCandidate } = releaseRepo(t)
  const review = 'Reviewed-by: claude-opus-5-6 r305-a-fp'
  const commit = (branch: string, message: string): string => {
    git(origin, 'checkout', '-q', branch)
    git(origin, 'commit', '-q', '--allow-empty', '-m', message)
    return git(origin, 'rev-parse', 'HEAD')
  }
  for (const branch of ['main', 'release/v0.0']) {
    const pending = commit(branch, 'chore: async review\n\nPost-review: pending r305-a-0123')
    commit(branch, 'chore: async review\n\nPost-review: pending r305-b-0123')
    const bare = commit(branch, 'chore: close\n\nCloses-post-review: r305-a-0123')
    const other = commit(branch, `review: b\n\nCloses-post-review: r305-b-0123\n${review}`)
    const picked = `(cherry picked from commit ${'a'.repeat(40)})`
    const closed = commit(
      branch,
      `review: a\n\n${review}\nCloses-post-review: r305-a-0123\n${picked}`,
    )
    const later = commit(branch, 'docs: prose may say Post-review: pending r305-c-0123')
    const verify = [pending, bare, other, closed, later].map(sha => run(sha))
    const resolved = (ref: string) =>
      resolveCandidate({ verify, smoke: [] }, '--version', 'v0.0.7', '--ref', ref)
    for (const [ref, open] of [
      [pending, 'r305-a-0123'],
      [bare, 'r305-a-0123, r305-b-0123'],
      [other, 'r305-a-0123'],
    ] as const) {
      const { code, stdout, stderr } = resolved(ref)
      assert.deepEqual([code, stdout], [1, ''], ref)
      assert.ok(stderr.includes(`kernel changes without an accepted review (${open})`), stderr)
    }
    for (const ref of [closed, later]) {
      const { code, out, stderr } = resolved(ref)
      assert.deepEqual([code, out.sha], [0, ref], stderr)
    }
  }
})

test('a branch that only looks like a release branch is refused, and so is a deleted release branch', t => {
  const { side, release, origin, resolveCandidate } = releaseRepo(t)
  const tip = release[1]!
  const green = { verify: [run(side), run(tip)], smoke: [] }
  for (const name of ['agents/release/v1', 'release/next', 'release/v1/agent'])
    git(origin, 'branch', name, side)
  const refused = (ref: string) => {
    const { code, stderr } = resolveCandidate(green, '--next-rc', '--ref', ref)
    assert.equal(code, 1)
    assert.match(stderr, /not an ancestor of origin\/main or of any/)
  }
  refused(side)
  git(origin, 'branch', '-D', 'release/v0.0')
  refused(tip)
})

test('a prerelease on a release/v* branch promotes to the final version', t => {
  const { release, resolveCandidate } = releaseRepo(t)
  const [rc, tip] = release as [string, string]
  const promote = (green: Run[], ref: string) =>
    resolveCandidate(
      { verify: green, smoke: [] },
      ...['--version', 'v0.0.7', '--ref', ref, '--promote-from', 'v0.0.7-rc.2'],
    )
  for (const ref of ['main', rc]) {
    const { code, out, stderr } = promote([run(rc, 'success', 'release/v0.0')], ref)
    assert.deepEqual(
      [code, out.sha, out.promote_mode, out.promote_from, out.minor_tag],
      [0, rc, 'true', 'v0.0.7-rc.2', '0.0'],
      stderr,
    )
  }
  const moved = promote([run(rc), run(tip)], 'release/v0.0')
  assert.equal(moved.code, 1)
  assert.match(moved.stderr, /does not resolve to promote_from/)
  const red = promote([run(tip)], 'main')
  assert.equal(red.code, 1)
  assert.match(red.stderr, /No successful 'Verify Kovo'/)
})

test('Verify Kovo and the candidate smoke run on pushes to main and release/v*', () => {
  for (const file of ['verify.yml', 'candidate-smoke.yml'])
    assert.deepEqual(workflow(`.github/workflows/${file}`).on.push, {
      branches: ['main', 'release/v*'],
    })
})

test('the static checks of a new release branch start at its fork point, those of an updated one at `before`', t => {
  const { main, release, clone } = releaseRepo(t)
  const job = workflow('.github/workflows/verify.yml').jobs['static-and-typecheck']
  const step = steps(job).find(s => s.run?.includes('--resolve-ci-base'))
  const [zeros, gone] = ['0'.repeat(40), 'f'.repeat(40)]
  const baseOf = (ref: string, head: string, before: string): string => {
    git(clone, 'checkout', '-q', '--detach', head)
    const githubEnv = join(clone, '..', 'github-env')
    writeFileSync(githubEnv, '')
    const script = step!.run!.replace('scripts/run-static-checks.ts', `${ROOT}/$&`)
    const env = { ...ENV, GITHUB_REF: ref, EVENT_BASE: before, GITHUB_ENV: githubEnv }
    const done = spawnSync('bash', ['-e', '-c', script], { cwd: clone, env, encoding: 'utf8' })
    assert.equal(done.status, 0, done.stderr)
    return readFileSync(githubEnv, 'utf8').trim().replace('KOVO_GATE_BASE_REF=', '')
  }
  const branch = 'refs/heads/release/v0.0'
  assert.equal(baseOf(branch, release[1]!, zeros), main[1])
  assert.equal(baseOf(branch, release[1]!, gone), main[1])
  assert.equal(baseOf(branch, release[1]!, release[0]!), release[0])
  assert.equal(baseOf(branch, main[1]!, zeros), main[0], 'a branch cut with no commit of its own')
  assert.equal(baseOf('refs/heads/main', main[3]!, main[1]!), main[1])
  assert.equal(baseOf('refs/heads/main', main[3]!, zeros), main[2])
})

test('the kernel review of a release/v* push also covers the whole branch; a push to main covers its own range', t => {
  const { main, release, clone } = releaseRepo(t)
  const job = workflow('.github/workflows/verify.yml').jobs['static-and-typecheck']
  const step = steps(job).find(s => s.run?.includes('check-kernel-review.ts'))
  const bin = join(clone, '..', 'node-bin')
  const calls = join(clone, '..', 'node-calls')
  mkdirSync(bin)
  const shim = '#!/bin/bash\necho "$*" >> "$CALLS"\n[[ "$*" != "$FAILS" ]]\n'
  writeFileSync(join(bin, 'node'), shim, { mode: 0o755 })
  const review = (base: string) => `scripts/check-kernel-review.ts --base ${base}`
  const reviews = (ref: string, head: string, before: string, fails = '') => {
    git(clone, 'checkout', '-q', '--detach', head)
    writeFileSync(calls, '')
    const env = {
      ...{ ...ENV, PATH: `${bin}${delimiter}${ENV.PATH}`, GITHUB_REF: ref },
      ...{ KOVO_GATE_BASE_REF: before, CALLS: calls, FAILS: fails },
    }
    const done = spawnSync('bash', ['-e', '-c', step!.run!], { cwd: clone, env, encoding: 'utf8' })
    const ran = readFileSync(calls, 'utf8').split('\n')
    return { code: done.status, ran: ran.filter(l => l.includes('check-kernel-review')) }
  }
  const [branch, tip, before] = ['refs/heads/release/v0.0', release[1]!, release[0]!]
  const whole = [review(before), review(main[1]!)]
  assert.deepEqual(reviews(branch, tip, before), { code: 0, ran: whole })
  // The push is clean, a push before it was not.
  assert.deepEqual(reviews(branch, tip, before, whole[1]), { code: 1, ran: whole })
  assert.deepEqual(reviews(branch, tip, before, whole[0]), { code: 1, ran: whole.slice(0, 1) })
  assert.deepEqual(reviews('refs/heads/main', main[3]!, main[2]!), {
    code: 0,
    ran: [review(main[2]!)],
  })
})

test('on a release/v* checkout the leak check fails without a local main and passes once the workflow step ran', t => {
  const { main, release, origin } = releaseRepo(t)
  git(origin, 'branch', 'release/v0.0.7', release[1]!)
  const checkout = join(origin, '..', 'checkout')
  git(origin, 'clone', '-q', '--branch', 'release/v0.0.7', origin, checkout)
  const localBranches = () =>
    git(checkout, 'for-each-ref', '--format=%(refname:short)', 'refs/heads')
  const leakCheck = () =>
    spawnSync(process.execPath, [join(ROOT, 'scripts/check-no-oss-vuln-leaks.mts')], {
      cwd: checkout,
      env: ENV,
      encoding: 'utf8',
    })
  assert.equal(localBranches(), 'release/v0.0.7')
  assert.equal(git(checkout, 'rev-parse', 'refs/remotes/origin/main'), main[3])
  const before = leakCheck()
  assert.equal(before.status, 1, before.stdout)
  assert.match(before.stderr, /git merge-base main HEAD .*Not a valid object name main/)

  const { jobs } = workflow('.github/workflows/verify.yml')
  for (const name of ['static-and-typecheck', 'fast-tests', 'e2e-ui']) {
    const step = steps(jobs[name]).find(
      s => s.name === 'Create local main for release-branch checks',
    )
    assert.ok(step?.run, name)
    const script: string = step.run
    // With checkout's origin/main, and without it, when the step has to fetch it.
    for (const fetched of [true, false]) {
      if (localBranches().includes('main')) git(checkout, 'branch', '-q', '-D', 'main')
      if (!fetched) git(checkout, 'update-ref', '-d', 'refs/remotes/origin/main')
      const done = spawnSync('bash', ['-e', '-c', script], {
        cwd: checkout,
        env: ENV,
        encoding: 'utf8',
      })
      assert.equal(done.status, 0, done.stderr)
      assert.equal(git(checkout, 'rev-parse', 'refs/heads/main'), main[3])
      assert.equal(git(checkout, 'rev-parse', 'refs/remotes/origin/main'), main[3])
      assert.equal(git(checkout, 'symbolic-ref', '--short', 'HEAD'), 'release/v0.0.7')
      const after = leakCheck()
      assert.equal(after.status, 0, after.stderr)
      assert.match(after.stdout, /check-no-oss-vuln-leaks: OK/)
    }
  }
})
