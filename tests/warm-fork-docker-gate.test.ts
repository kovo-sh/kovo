/**
 * A diff touching a lab fork runtime file runs the real PostgreSQL and MySQL isolation suites side by side before it
 * lands: merge-stream.sh run_docker_fidelity invokes them with KOVO_REQUIRE_DOCKER_TESTS=1 whatever the state of the kovo-worker image, hands them
 * to pool nodes when this host has no Docker daemon (their exit is the verdict, 75 none), and costs an unrelated diff
 * nothing. A diff touching container-pool reuse runs the real attorney wipe suite the same way, and on a pool node too
 * when this host's worker image is missing or stale.
 * Real processes: the real function text (extracted exactly as merge-batch-landing.mts does) and a real git repo, with
 * `docker` and `node` shims that log each call (< 5s, no Docker daemon).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  accessSync,
  chmodSync,
  constants,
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
  `${LAB}/lab-fork-shared-mounts.ts`,
  `${LAB}/lab-fork-launch-pipeline.ts`,
  `${LAB}/lab-fork-cloned-server.ts`,
  `${LAB}/lab-fork-pg-server.ts`,
  `${LAB}/lab-fork-mysql-server.ts`,
]
const WARM_SUITE = 'tests/lab-fork-pg-isolation-docker.test.ts'
const MYSQL_SUITE = 'tests/lab-fork-mysql-isolation-docker.test.ts'
const FIDELITY_SUITE = 'tests/docker-boundary-fidelity.test.ts'
const POOL_SUITE = 'tests/attorney-sandbox-wipe-docker.test.ts'
/** Each container-pool file, and whether it is a boundary file as well. */
const POOL_FILES = [
  ['src/server/orchestration/judged-attorney-sandbox.ts', true],
  ['src/server/engine/worker-shell-pool.ts', true],
  ['src/server/engine/coding-swarm/seam-workspace.ts', false],
  [POOL_SUITE, false],
] as const
const POOL_RUN = `node require=1 context=unset --test ${POOL_SUITE}`
const WARM_RUN = `node require=1 context=unset --test ${WARM_SUITE}`
const MYSQL_RUN = `node require=1 context=unset --test ${MYSQL_SUITE}`
/** Both suites run side by side: their order in the log means nothing. */
const WARM_RUNS = [WARM_RUN, MYSQL_RUN].toSorted()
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
const PG_IMAGES = 'postgres:16-alpine node:24-bookworm-slim'
const MYSQL_IMAGES = 'mariadb:11.4 mysql:8.4.2'
/** A tagged suite, run only through the node shim. */
const tagged = (images: string): string => `/**\n * @landing-docker-images ${images}\n */\n`
put(join(repo, WARM_SUITE), tagged(PG_IMAGES))
put(join(repo, MYSQL_SUITE), tagged(MYSQL_IMAGES))
put(join(repo, FIDELITY_SUITE), '// run only through the node shim\n')
put(join(repo, POOL_SUITE), '// run only through the node shim\n')
put(join(repo, 'worker/a.txt'), 'a\n')
put(
  join(repo, 'scripts/worker-source-hash.sh'),
  `[[ "$1" == --print-hash ]] && exec git rev-parse HEAD:worker
echo "build $*" >>"$CALLS"
exit "\${BUILD_RC:-0}"
`,
)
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
echo "node require=\${KOVO_REQUIRE_DOCKER_TESTS-unset} context=\${NODE_TEST_CONTEXT-unset} $*\${KOVO_WORKER_IMAGE:+ image=$KOVO_WORKER_IMAGE}\${KOVO_REQUIRE_KVM_TESTS:+ kvm=$KOVO_REQUIRE_KVM_TESTS}" >>"$CALLS"
[[ "$*" == *"${WARM_SUITE}" ]] && exit "$WARM_RC"
[[ "$*" == *"${MYSQL_SUITE}" ]] && exit "$MYSQL_RC"
[[ "$*" == *"${POOL_SUITE}" ]] && exit "$POOL_RC"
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
  mysqlRc: number
  poolRc: number
  fidelityRc: number
}
const HOST: Host = {
  docker: 'up',
  image: 'missing',
  warmRc: 0,
  mysqlRc: 0,
  poolRc: 0,
  fidelityRc: 0,
}

/** Commit a change to `files` on top of `base` (dropping `removed`) and run the real function over that range. */
function gate(
  files: readonly string[],
  host: Partial<Host> = {},
  removed: readonly string[] = [],
  added: Readonly<Record<string, string>> = {},
  from = base,
) {
  const h = { ...HOST, ...host }
  git('checkout', '-q', '--detach', from)
  for (const [file, text] of Object.entries(added)) put(join(repo, file), text)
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
      BASE: from,
      TIP: tip,
      INFO_RC: h.docker === 'up' ? '0' : '1',
      IMAGE: h.image,
      WARM_RC: String(h.warmRc),
      MYSQL_RC: String(h.mysqlRc),
      POOL_RC: String(h.poolRc),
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
  test(`${file} runs both isolation suites, and their exit codes are the verdict`, () => {
    const pass = gate([file])
    assert.equal(pass.rc, 0, pass.err)
    assert.deepEqual(pass.suites.toSorted(), WARM_RUNS)
    for (const failing of [{ warmRc: 1 }, { mysqlRc: 1 }]) {
      const fail = gate([file], failing)
      assert.equal(fail.rc, 1, fail.err)
      assert.deepEqual(fail.suites.toSorted(), WARM_RUNS)
    }
  })
}

test('one suite failing outranks the other giving no verdict; no verdict alone is 75', () => {
  for (const [warmRc, mysqlRc, rc] of [
    [75, 1, 1],
    [1, 75, 1],
    [75, 0, 75],
    [0, 75, 75],
  ] as const) {
    const got = gate([WARM_FILES[0]!], { warmRc, mysqlRc })
    assert.equal(got.rc, rc, got.err)
  }
})

for (const docker of ['down', 'absent'] as const) {
  test(`docker ${docker}: every suite runs on a pool node, whose exit is the verdict and never a skip`, () => {
    const at = `${join(scriptDir, 'lib/merge-docker-suite.mts')} --root ${repo}`
    const handed = (runs: readonly string[], suites: readonly (readonly [string, string])[]) => {
      assert.equal(runs.length, suites.length, runs.join('\n'))
      for (const [k, [images, suite]] of suites.entries())
        assert.ok(runs[k]?.endsWith(` ${at} --images ${images} --test ${suite}`), runs[k])
    }
    const resets = [
      [MYSQL_IMAGES, MYSQL_SUITE],
      [PG_IMAGES, WARM_SUITE],
    ] as const
    const boundary = ['kovo-worker:tree', FIDELITY_SUITE] as const
    for (const warmRc of [0, 1, 75]) {
      const got = gate(WARM_FILES, { docker, warmRc })
      assert.equal(got.rc, warmRc, got.err)
      handed(got.suites.slice(0, 2).toSorted(), resets)
      handed(got.suites.slice(2), warmRc === 0 ? [boundary] : [])
      for (const named of WARM_FILES) assert.ok(got.err.includes(named), got.err)
    }
    for (const fidelityRc of [0, 1, 75]) {
      const got = gate([`${LAB}/other.ts`], { docker, fidelityRc })
      assert.equal(got.rc, fidelityRc, got.err)
      handed(got.suites, [boundary])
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

test('the pool runner requires KVM of a suite tagged for it, and a node without it is no verdict', () => {
  const usable = (() => {
    try {
      accessSync('/dev/kvm', constants.R_OK | constants.W_OK)
      return true
    } catch {
      return false
    }
  })()
  const suite = 'tests/guest-docker.test.ts'
  git('checkout', '-q', '--detach', base)
  put(
    join(repo, suite),
    '/**\n * @landing-docker-images postgres:16-alpine\n * @landing-requires-kvm\n */\n',
  )
  git('add', '-A')
  git('commit', '-qm', 'a suite that boots guests')
  writeFileSync(calls, '')
  const argv = ['--root', repo, '--images', 'postgres:16-alpine', '--test', suite]
  const env = {
    ...{ ...process.env, NODE_TEST_CONTEXT: 'child-v8', KOVO_REQUIRE_KVM_TESTS: undefined },
    PATH: `${dockerBin}${delimiter}${tools}`,
    ...{ HOME: tmp, KOVO_STATE_DIR: join(tmp, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
    ...{ INFO_RC: '0', IMAGE: 'stale', WARM_RC: '0', FIDELITY_RC: '0' },
  }
  const r = spawnSync(process.execPath, [SUITE_RUNNER, ...argv], { encoding: 'utf8', env })
  const suites = readFileSync(calls, 'utf8')
    .split('\n')
    .filter(l => l.startsWith('node '))
  assert.equal(r.status, usable ? 0 : 75, r.stderr)
  assert.deepEqual(suites, usable ? [`node require=1 context=unset --test ${suite} kvm=1`] : [])
  if (!usable) assert.match(r.stderr, /no usable \/dev\/kvm/)
})

test("the tree's worker image is the node's own when fresh, else one built under its own tag; no image is 75", () => {
  const own = `kovo-worker:src-${workerHash.slice(0, 12)}`
  const run = (image: Host['image'], buildRc = 0) => {
    writeFileSync(calls, '')
    const argv = ['--root', repo, '--images', 'kovo-worker:tree', '--test', FIDELITY_SUITE]
    const env = {
      ...process.env,
      PATH: `${dockerBin}${delimiter}${tools}`,
      ...{ HOME: tmp, KOVO_STATE_DIR: join(tmp, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
      ...{ INFO_RC: '0', IMAGE: image, WARM_RC: '0', FIDELITY_RC: '0', BUILD_RC: String(buildRc) },
    }
    const r = spawnSync(process.execPath, [SUITE_RUNNER, ...argv], { encoding: 'utf8', env })
    const log = readFileSync(calls, 'utf8').split('\n')
    return { rc: r.status, err: r.stderr, log: log.filter(l => /^(?:build|node) /.test(l)) }
  }
  git('checkout', '-q', '--detach', base)
  const suite = `node require=1 context=unset --test ${FIDELITY_SUITE} image=`
  const fresh = run('fresh')
  assert.equal(fresh.rc, 0, fresh.err)
  assert.deepEqual(fresh.log, [`${suite}kovo-worker:v4`])
  const stale = run('stale')
  assert.equal(stale.rc, 0, stale.err)
  assert.deepEqual(stale.log, [`build --tag ${own}`, `${suite}${own}`])
  const broken = run('stale', 1)
  assert.equal(broken.rc, 75, broken.err)
  assert.deepEqual(broken.log, [`build --tag ${own}`])
  assert.match(broken.err, /no worker image of this tree/)
})

test('a merged tree without the isolation suite fails closed', () => {
  const got = gate([WARM_FILES[0]!], {}, [WARM_SUITE])
  assert.equal(got.rc, 1, got.err)
  assert.deepEqual(got.suites, [MYSQL_RUN])
  assert.match(got.err, /lab-fork-pg-isolation-docker\.test\.ts missing from the merged tree/)
})

test('a diff cannot drop a suite by untagging it, and a new tagged suite runs without a list to edit', () => {
  const untagged = gate([WARM_FILES[0]!, MYSQL_SUITE])
  assert.equal(untagged.rc, 0, untagged.err)
  assert.deepEqual(untagged.suites.toSorted(), WARM_RUNS)
  const added = 'tests/another-engine-docker.test.ts'
  // A test that only quotes the tag (as this file does) is no suite.
  const quoted = "const t = '/**\\n * @landing-docker-images x\\n */'\n"
  const more = gate([WARM_FILES[0]!], {}, [], {
    [added]: tagged('sqlite:1'),
    'tests/quotes-the-tag.test.ts': quoted,
  })
  assert.equal(more.rc, 0, more.err)
  assert.deepEqual(
    more.suites.toSorted(),
    [`node require=1 context=unset --test ${added}`, ...WARM_RUNS].toSorted(),
  )
})

test('no tagged suite at either end fails closed', () => {
  git('checkout', '-q', '--detach', base)
  for (const suite of [WARM_SUITE, MYSQL_SUITE]) rmSync(join(repo, suite))
  git('commit', '-qam', 'no suites')
  const got = gate([WARM_FILES[0]!], {}, [], {}, git('rev-parse', 'HEAD'))
  assert.equal(got.rc, 1, got.err)
  assert.deepEqual(got.suites, [])
  assert.match(got.err, /no test carries '@landing-docker-images '/)
})

test('a stale worker image skips only the boundary suite', () => {
  const got = gate([WARM_FILES[0]!], { image: 'stale' })
  assert.equal(got.rc, 0, got.err)
  assert.deepEqual(got.suites.toSorted(), WARM_RUNS)
})

test('with a fresh worker image the boundary suite runs after the isolation suites, and either failure blocks', () => {
  const both = gate([WARM_FILES[0]!], { image: 'fresh' })
  assert.equal(both.rc, 0, both.err)
  assert.deepEqual(both.suites.slice(0, 2).toSorted(), WARM_RUNS)
  assert.deepEqual(both.suites.slice(2), [FIDELITY_RUN])
  const warm = gate([WARM_FILES[0]!], { image: 'fresh', warmRc: 1 })
  assert.equal(warm.rc, 1, warm.err)
  assert.deepEqual(warm.suites.toSorted(), WARM_RUNS)
  const fidelity = gate([WARM_FILES[0]!], { image: 'fresh', fidelityRc: 1 })
  assert.equal(fidelity.rc, 1, fidelity.err)
})

for (const [file, boundary] of POOL_FILES) {
  test(`${file} runs the attorney wipe suite in a real container, and its exit is the verdict`, () => {
    for (const poolRc of [0, 1, 75]) {
      const here = gate([file], { image: 'fresh', poolRc })
      assert.equal(here.rc, poolRc, here.err)
      const then = boundary && poolRc === 0 ? [FIDELITY_RUN] : []
      assert.deepEqual(here.suites, [POOL_RUN, ...then])
      assert.ok(here.err.includes(`container pool reuse (${file})`), here.err)
    }
  })
}

test('no Docker daemon, or no fresh worker image: the wipe suite runs on a pool node, never a skip', () => {
  const runner = join(scriptDir, 'lib/merge-docker-suite.mts')
  const handed = ` ${runner} --root ${repo} --images kovo-worker:tree --test ${POOL_SUITE}`
  for (const host of [
    { docker: 'down' },
    { docker: 'absent' },
    { image: 'missing' },
    { image: 'stale' },
  ] as const) {
    for (const [file, boundary] of POOL_FILES) {
      for (const poolRc of [0, 1, 75]) {
        const got = gate([file], { ...host, poolRc })
        assert.equal(got.rc, poolRc, got.err)
        assert.ok(got.suites[0]?.endsWith(handed), got.err)
        const andBoundary = boundary && poolRc === 0 && 'docker' in host
        assert.equal(got.suites.length, andBoundary ? 2 : 1, got.suites.join('\n'))
      }
    }
    rmSync(runner)
    const alone = gate([POOL_FILES[0][0]], host)
    put(runner, RUNNER_STUB)
    assert.equal(alone.rc, 75, alone.err)
    assert.deepEqual(alone.suites, [])
  }
})

test('a merged tree without the wipe suite fails closed, wherever it would run', () => {
  for (const docker of ['up', 'down', 'absent'] as const) {
    const got = gate([POOL_FILES[0][0]], { docker, image: 'fresh' }, [POOL_SUITE])
    assert.equal(got.rc, 1, got.err)
    assert.deepEqual(got.suites, [])
    assert.match(got.err, /attorney-sandbox-wipe-docker\.test\.ts missing from the merged tree/)
  }
})

test('an unrelated diff calls neither docker nor node', () => {
  const got = gate(['docs/notes.md', `docs/${WARM_FILES[0]}`, `docs/${POOL_FILES[0][0]}`])
  assert.equal(got.rc, 0, got.err)
  assert.deepEqual(got.calls, [])
})

test('another lab runtime file runs the boundary suite alone', () => {
  const fresh = gate([`${LAB}/other.ts`], { image: 'fresh' })
  assert.equal(fresh.rc, 0, fresh.err)
  assert.deepEqual(fresh.suites, [FIDELITY_RUN])
})

test('every gated path exists, and the real isolation suites carry the tag with each image they start', () => {
  const root = resolve(import.meta.dirname, '..')
  for (const file of WARM_FILES) assert.ok(existsSync(join(root, file)), file)
  for (const [suite, images] of [
    [WARM_SUITE, PG_IMAGES],
    [MYSQL_SUITE, MYSQL_IMAGES],
  ] as const) {
    const [header = ''] = readFileSync(join(root, suite), 'utf8').split('\n */\n', 1)
    assert.ok(header.endsWith(`\n * @landing-docker-images ${images}`), suite)
  }
})
