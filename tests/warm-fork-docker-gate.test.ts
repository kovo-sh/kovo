/**
 * A diff touching a warm-fork lab runtime file runs the real PostgreSQL reset suite before it lands: merge-stream.sh
 * run_docker_fidelity invokes it with KOVO_REQUIRE_DOCKER_TESTS=1 whatever the state of the kovo-worker image, hands it
 * to a pool node when this host has no Docker daemon (its exit is the verdict, 75 none), and costs an unrelated diff
 * nothing.
 * Real processes: the real function text (extracted exactly as merge-batch-landing.mts does) and a real git repo, with
 * `docker` and `node` shims that log each call (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'

const MS = resolve(import.meta.dirname, '../scripts/merge-stream.sh')
const SUITE_RUNNER = resolve(import.meta.dirname, '../scripts/lib/merge-docker-suite.mts')
const RUNNER_STUB = '// run only through the node shim\n'
const LAB = 'src/server/runtime/lab'
const WARM_FILES = [
  `${LAB}/lab-fork-warm-pod.ts`,
  `${LAB}/lab-fork-write-surface.ts`,
  `${LAB}/lab-fork-shared-mounts.ts`,
  `${LAB}/lab-fork-launch-pipeline.ts`,
]
const WARM_SUITE = 'tests/ffr-warm-resets-pg-docker.test.ts'
const FIDELITY_SUITE = 'tests/docker-boundary-fidelity.test.ts'
const WARM_RUN = `node require=1 context=unset --test ${WARM_SUITE}`
const FIDELITY_RUN = `node require=1 context=unset --test --test-timeout=60000 ${FIDELITY_SUITE}`

const tmp = mkdtempSync(join(tmpdir(), 'warm-fork-gate-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

function put(path: string, text: string, mode = 0o644): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
  chmodSync(path, mode)
}

function git(...args: string[]): string {
  const id = ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false']
  const r = spawnSync('git', [...id, ...args], { cwd: repo, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

const repo = join(tmp, 'repo')
put(join(repo, WARM_SUITE), '// run only through the node shim\n')
put(join(repo, FIDELITY_SUITE), '// run only through the node shim\n')
put(join(repo, 'worker/a.txt'), 'a\n')
git('init', '-q')
git('add', '-A')
git('commit', '-qm', 'base')
const base = git('rev-parse', 'HEAD')
const workerHash = git('rev-parse', 'HEAD:worker')

const calls = join(tmp, 'calls.log')
const scriptDir = join(tmp, 'scripts')
put(join(scriptDir, 'lib/prefer-mise-node.sh'), 'prefer_mise_node() { :; }\n')
put(join(scriptDir, 'lib/merge-docker-suite.mts'), RUNNER_STUB)

// The PATH holds only the shims and the tools the function needs, so a host docker is never found.
const tools = join(tmp, 'tools')
mkdirSync(tools)
for (const tool of ['bash', 'env', 'git', 'grep', 'head', 'paste', 'awk']) {
  const found = (process.env.PATH ?? '')
    .split(delimiter)
    .map(dir => join(dir, tool))
    .find(path => existsSync(path))
  assert.ok(found, `${tool} is on PATH`)
  symlinkSync(found, join(tools, tool))
}
put(
  join(tools, 'node'),
  `#!/usr/bin/env bash
echo "node require=\${KOVO_REQUIRE_DOCKER_TESTS-unset} context=\${NODE_TEST_CONTEXT-unset} $*" >>"$CALLS"
[[ "$*" == *"${WARM_SUITE}" ]] && exit "$WARM_RC"
exit "$FIDELITY_RC"
`,
  0o755,
)
const dockerBin = join(tmp, 'docker-bin')
put(
  join(dockerBin, 'docker'),
  `#!/usr/bin/env bash
echo "docker $*" >>"$CALLS"
[[ "$1" == info ]] && exit "$INFO_RC"
[[ "$IMAGE" == missing ]] && exit 1
[[ "$*" == *'-f '* ]] && { [[ "$IMAGE" == fresh ]] && echo ${workerHash} || echo stale; }
exit 0
`,
  0o755,
)

interface Host {
  docker: 'up' | 'down' | 'absent'
  image: 'fresh' | 'stale' | 'missing'
  warmRc: number
  fidelityRc: number
}
const HOST: Host = { docker: 'up', image: 'missing', warmRc: 0, fidelityRc: 0 }

/** Commit a change to `files` on top of `base` (dropping `removed`) and run the real function over that range. */
function gate(files: readonly string[], host: Partial<Host> = {}, removed: readonly string[] = []) {
  const h = { ...HOST, ...host }
  git('checkout', '-q', '--detach', base)
  for (const file of files) put(join(repo, file), 'changed\n')
  for (const file of removed) rmSync(join(repo, file))
  git('add', '-A')
  git('commit', '-qm', 'tip')
  const tip = git('rev-parse', 'HEAD')
  writeFileSync(calls, '')
  // The caller's shell options and call shape in merge-stream.sh.
  const script = `set -euo pipefail
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$MS")"
rc=0; run_docker_fidelity "$REPO" "$BASE" "$TIP" || rc=$?
echo "rc=$rc"`
  const r = spawnSync(join(tools, 'bash'), ['-c', script], {
    encoding: 'utf8',
    env: {
      PATH: h.docker === 'absent' ? tools : `${dockerBin}${delimiter}${tools}`,
      NODE_TEST_CONTEXT: 'child-v8',
      SCRIPT_DIR: scriptDir,
      CALLS: calls,
      MS,
      REPO: repo,
      BASE: base,
      TIP: tip,
      INFO_RC: h.docker === 'up' ? '0' : '1',
      IMAGE: h.image,
      WARM_RC: String(h.warmRc),
      FIDELITY_RC: String(h.fidelityRc),
    },
  })
  const log = readFileSync(calls, 'utf8').split('\n').filter(Boolean)
  return {
    rc: Number(/^rc=(\d+)$/m.exec(r.stdout)?.[1] ?? -1),
    err: `${r.stdout}${r.stderr}`,
    calls: log,
    suites: log.filter(line => line.startsWith('node ')),
  }
}

for (const file of WARM_FILES) {
  test(`${file} runs the reset suite, and its exit code is the verdict`, () => {
    const pass = gate([file])
    assert.equal(pass.rc, 0, pass.err)
    assert.deepEqual(pass.suites, [WARM_RUN])
    const fail = gate([file], { warmRc: 1 })
    assert.equal(fail.rc, 1, fail.err)
    assert.deepEqual(fail.suites, [WARM_RUN])
  })
}

for (const docker of ['down', 'absent'] as const) {
  test(`docker ${docker}: the suite runs on a pool node, whose exit is the verdict and never a skip`, () => {
    for (const warmRc of [0, 1, 75]) {
      const got = gate(WARM_FILES, { docker, warmRc })
      assert.equal(got.rc, warmRc, got.err)
      const [run, ...rest] = got.suites
      assert.deepEqual(rest, [])
      const images = 'postgres:16-alpine postgres:12-alpine node:24-bookworm-slim'
      const at = `${join(scriptDir, 'lib/merge-docker-suite.mts')} --root ${repo}`
      assert.ok(run?.endsWith(` ${at} --images ${images} --test ${WARM_SUITE}`), run)
      for (const named of WARM_FILES) assert.ok(got.err.includes(named), got.err)
    }
  })
}

test('no Docker daemon and no pool runner beside the script: no verdict (75)', () => {
  const runner = join(scriptDir, 'lib/merge-docker-suite.mts')
  rmSync(runner)
  const got = gate(WARM_FILES, { docker: 'absent' })
  put(runner, RUNNER_STUB)
  assert.equal(got.rc, 75, got.err)
  assert.deepEqual(got.suites, [])
})

test('the pool runner reads the suite exit; a missing daemon or image is no verdict, never a pass or a failure', () => {
  const run = (host: Partial<Host>, images = 'postgres:16-alpine node:24-bookworm-slim') => {
    const h = { ...HOST, image: 'stale' as const, ...host }
    writeFileSync(calls, '')
    const r = spawnSync(
      process.execPath,
      [SUITE_RUNNER, '--root', repo, '--images', images, '--test', WARM_SUITE],
      {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: `${h.docker === 'absent' ? '' : `${dockerBin}${delimiter}`}${tools}`,
          HOME: tmp,
          KOVO_STATE_DIR: join(tmp, 'state'),
          KOVO_POOL_OFF: '1',
          NODE_TEST_CONTEXT: 'child-v8',
          CALLS: calls,
          INFO_RC: h.docker === 'up' ? '0' : '1',
          IMAGE: h.image,
          WARM_RC: String(h.warmRc),
          FIDELITY_RC: '0',
        },
      },
    )
    const suites = readFileSync(calls, 'utf8')
      .split('\n')
      .filter(l => l.startsWith('node '))
    return { rc: r.status, suites, err: r.stderr }
  }
  for (const warmRc of [0, 1]) {
    const got = run({ warmRc })
    assert.equal(got.rc, warmRc, got.err)
    assert.deepEqual(got.suites, [WARM_RUN])
  }
  for (const [host, why] of [
    [{ docker: 'down' }, /no Docker daemon/],
    [{ docker: 'absent' }, /no Docker daemon/],
    [{ image: 'missing' }, /image postgres:16-alpine is missing/],
  ] as const) {
    const got = run(host)
    assert.equal(got.rc, 75, got.err)
    assert.deepEqual(got.suites, [])
    assert.match(got.err, why)
  }
})

test('a merged tree without the reset suite fails closed', () => {
  const got = gate([WARM_FILES[0]!], {}, [WARM_SUITE])
  assert.equal(got.rc, 1, got.err)
  assert.deepEqual(got.suites, [])
  assert.match(got.err, /ffr-warm-resets-pg-docker\.test\.ts missing from the merged tree/)
})

test('a stale worker image skips only the boundary suite', () => {
  const got = gate([WARM_FILES[0]!], { image: 'stale' })
  assert.equal(got.rc, 0, got.err)
  assert.deepEqual(got.suites, [WARM_RUN])
})

test('with a fresh worker image both suites run, and either failure blocks', () => {
  const both = gate([WARM_FILES[0]!], { image: 'fresh' })
  assert.equal(both.rc, 0, both.err)
  assert.deepEqual(both.suites, [WARM_RUN, FIDELITY_RUN])
  const warm = gate([WARM_FILES[0]!], { image: 'fresh', warmRc: 1 })
  assert.equal(warm.rc, 1, warm.err)
  assert.deepEqual(warm.suites, [WARM_RUN])
  const fidelity = gate([WARM_FILES[0]!], { image: 'fresh', fidelityRc: 1 })
  assert.equal(fidelity.rc, 1, fidelity.err)
})

test('an unrelated diff calls neither docker nor node', () => {
  const got = gate(['docs/notes.md', `docs/${WARM_FILES[0]}`])
  assert.equal(got.rc, 0, got.err)
  assert.deepEqual(got.calls, [])
})

test('another lab runtime file keeps the boundary lane as it was: no reset suite, no Docker is a skip', () => {
  const file = `${LAB}/other.ts`
  const fresh = gate([file], { image: 'fresh' })
  assert.equal(fresh.rc, 0, fresh.err)
  assert.deepEqual(fresh.suites, [FIDELITY_RUN])
  const down = gate([file], { docker: 'down' })
  assert.equal(down.rc, 0, down.err)
  assert.deepEqual(down.calls, ['docker info'])
})
