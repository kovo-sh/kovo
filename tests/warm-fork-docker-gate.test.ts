/**
 * A diff touching a lab fork or VM snapshot file, or a tagged suite, runs every tagged real-engine suite that GitHub does
 * not run (here all: the repo has no workflow; docker-suite-pick.test.ts has the others) side by side before it lands: merge-stream.sh run_docker_fidelity invokes them with KOVO_REQUIRE_DOCKER_TESTS=1 whatever the state of
 * the kovo-worker image, hands one to a pool node when this host lacks what it needs (a Docker daemon, an image, KVM;
 * its exit is the verdict, 75 none), and costs an unrelated diff nothing. A suite tagged for KVM always runs with
 * KOVO_REQUIRE_KVM_TESTS=1: without it the guest cases skip, and the suite passes having booted nothing. A diff touching container-pool reuse runs the real attorney wipe suite the same way, and on a pool node too
 * when this host's worker image is missing or stale. A suite that hangs is ended on its node with every process it
 * started, before the wait for it is over; hung on two nodes, it fails the diff that changes it and no other.
 * The first suite the tree fails settles them all: the ones beside it are stopped. One without a verdict stops nothing, and
 * neither does one that left its failed cases in the records of a landing check.
 * Real processes: the real function text (extracted exactly as merge-batch-landing.mts does) and a real git repo, with
 * `docker` and `node` shims that log each call (< 5s, no Docker daemon). The cases run side by side: the shims and the
 * base commit are shared and only read; each case owns its repo, script dir, HOME and call log (`newCase`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  accessSync,
  chmodSync,
  constants,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { dockerSuites } from '../scripts/lib/mac-docker-suites.mts'
import { RUN_SUITE, runSuiteOnTwoNodes } from '../scripts/lib/merge-docker-suite.mts'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { TRAIN_CHILD_KILL_AFTER_MS } from '../scripts/lib/merge-train-kernel-review-child.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../scripts/lib/merge-train-kernel-review.mts'
import {
  ROW_TOOL_DEADLINE_ENV,
  type RowToolOutcome,
} from '../scripts/lib/merge-train-manifest-conflict.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const MS = resolve(import.meta.dirname, '../scripts/merge-stream.sh')
const SUITE_RUNNER = resolve(import.meta.dirname, '../scripts/lib/merge-docker-suite.mts')
const PICKER = resolve(import.meta.dirname, '../scripts/lib/docker-suite-pick.mts')
const RUNNER_STUB = '// run only through the node shim\n'
const LAB = 'src/server/runtime/lab'
const WARM_FILES = [
  `${LAB}/lab-fork-shared-mounts.ts`,
  `${LAB}/lab-fork-launch-pipeline.ts`,
  `${LAB}/lab-fork-cloned-server.ts`,
  `${LAB}/lab-fork-cloned-server-contracts.ts`,
  `${LAB}/lab-fork-cloned-server-inspect.ts`,
  `${LAB}/lab-fork-cloned-server-s0.ts`,
  `${LAB}/lab-fork-cloned-server-isolation.ts`,
  `${LAB}/lab-fork-pg-server.ts`,
  `${LAB}/lab-fork-mysql-server.ts`,
  `${LAB}/lab-fork-coordinator.ts`,
  `${LAB}/lab-fork-snapshot.ts`,
  `${LAB}/lab-fork-snapshot-host.ts`,
  `${LAB}/lab-fork-snapshot-pod.ts`,
  `${LAB}/sandbox-rule-vm.ts`,
  `${LAB}/sandbox-rule-image-stage.ts`,
  `${LAB}/vm/qmp-session.ts`,
  `${LAB}/vm/vm-clone-materializer.ts`,
  `${LAB}/vm/vm-template-builder.ts`,
  'src/server/lab-runner.ts',
  'packages/cli/src/runtime/qmp.mjs',
  'packages/cli/src/runtime/vm-artifacts.mjs',
  'packages/cli/src/runtime/vm-manifests.mjs',
  'packages/cli/src/runtime/vm-download.mjs',
  'packages/cli/src/runtime/vm-archive.mjs',
  'tests/helpers/fork-real-db-lab.ts',
  'tests/helpers/vm-host-artifacts.ts',
]
const WARM_SUITE = 'tests/lab-fork-pg-isolation-docker.test.ts'
const MYSQL_SUITE = 'tests/lab-fork-mysql-isolation-docker.test.ts'
const FIDELITY_SUITE = 'tests/docker-boundary-fidelity.test.ts'
const POOL_SUITE = 'tests/attorney-sandbox-wipe-docker.test.ts'
/** A lab runtime file that the boundary suite imports, and that is no lab fork file. */
const BOUNDARY_FILE = 'src/server/runtime/sandbox/worker-backend.ts'
/** Each container-pool file, and whether the boundary suite imports it as well. */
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

const GIT_ID = ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false']
/** One date for all: the same change is the same commit in every case. */
const GIT_ENV = { ...process.env, GIT_AUTHOR_DATE: '@0 +0000', GIT_COMMITTER_DATE: '@0 +0000' }
/** The base commit every case starts from: copied per case, never changed after the setup below. */
const baseRepo = join(tmp, 'base-repo')
function baseGit(...args: string[]): string {
  const r = spawnSync('git', [...GIT_ID, ...args], { cwd: baseRepo, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}

const PG_IMAGES = 'postgres:16-alpine node:24-bookworm-slim'
const MYSQL_IMAGES = 'mariadb:11.4 mysql:8.4.2'
/** A tagged suite, run only through the node shim. */
const guest = (images: string): string =>
  `/**\n * @landing-docker-images ${images}\n * @landing-requires-kvm\n */\n`
const podmanGuest = (images: string): string =>
  guest(images).replace('\n */', '\n * @landing-requires-podman\n */')
const tagged = (images: string): string => `/**\n * @landing-docker-images ${images}\n */\n`
put(join(baseRepo, WARM_SUITE), tagged(PG_IMAGES))
put(join(baseRepo, MYSQL_SUITE), tagged(MYSQL_IMAGES))
put(
  join(baseRepo, FIDELITY_SUITE),
  [BOUNDARY_FILE, ...POOL_FILES.flatMap(([file, boundary]) => (boundary ? [file] : []))]
    .map(file => `import '../${file}'\n`)
    .join(''),
)
put(join(baseRepo, POOL_SUITE), '// run only through the node shim\n')
put(join(baseRepo, 'worker/a.txt'), 'a\n')
put(
  join(baseRepo, 'scripts/worker-source-hash.sh'),
  `[[ "$1" == --print-hash ]] && exec git rev-parse HEAD:worker
echo "build $*" >>"$CALLS"
exit "\${BUILD_RC:-0}"
`,
)
baseGit('init', '-q')
baseGit('add', '-A')
baseGit('commit', '-qm', 'base')
const base = baseGit('rev-parse', 'HEAD')
const workerHash = baseGit('rev-parse', 'HEAD:worker')

// The PATH holds only the shims and the tools the function needs, so a host docker is never found.
const tools = join(tmp, 'tools')
mkdirSync(tools)
mkdirSync(join(tmp, 'picked'))
const onPath = (tool: string): string => {
  const found = (process.env.PATH ?? '')
    .split(delimiter)
    .map(dir => join(dir, tool))
    .find(path => existsSync(path))
  assert.ok(found, `${tool} is on PATH`)
  return found
}
const TOOLS = ['bash', 'env', 'git', 'grep', 'head', 'paste', 'awk', 'flock', 'mkdir', 'ps', 'sort']
for (const tool of [...TOOLS, 'mktemp', 'mv', 'rm', 'sleep', 'setsid', 'tail', 'timeout'])
  symlinkSync(onPath(tool), join(tools, tool))
put(
  join(tools, 'node'),
  `#!/usr/bin/env bash
if [[ "$1" == */docker-owner-sweep.mts ]]; then
  alive=0
  for pid in $([[ -z "\${HANG:-}" ]] || echo "$(<"$HANG")"); do ! kill -s 0 "$pid" 2>/dev/null || alive=$(( alive + 1 )); done
  echo "sweep \${*:2} started=$([[ -z "\${HANG:-}" ]] || grep -c . "$HANG") alive=$alive" >>"$CALLS"
  exit "\${SWEEP_RC:-0}"
fi
# No landing stands, and it says no more: it is no suite.
[[ "$1" != */docker-landing-stand.mts ]] || exit 0
# The real answer to which suites run: it starts none. Asked once per pair of commits.
if [[ "$1" == */docker-suite-pick.mts ]]; then
  said='${join(tmp, 'picked')}'/"$9-\${11}"
  if [[ ! -f "$said" ]]; then
    NODE_COMPILE_CACHE='${process.env.NODE_COMPILE_CACHE ?? join(tmp, 'compiled')}' '${process.execPath}' '${PICKER}' "\${@:2}" >"$said.$$" || exit
    mv "$said.$$" "$said"
  fi
  printf '%s' "$(<"$said")"
  exit
fi
echo "node require=\${KOVO_REQUIRE_DOCKER_TESTS-unset} context=\${NODE_TEST_CONTEXT-unset} $*\${KOVO_WORKER_IMAGE:+ image=$KOVO_WORKER_IMAGE}\${KOVO_REQUIRE_KVM_TESTS:+ kvm=$KOVO_REQUIRE_KVM_TESTS}" >>"$CALLS"
if [[ -n "\${HANG:-}" ]]; then
  [[ -z "\${IGNORES_TERM:-}" ]] || trap '' TERM
  echo 'the output so far'
  sleep 1000 & echo $! >>"$HANG"
  setsid sleep 1000 & echo $! >>"$HANG"
  echo $$ >>"$HANG"
  wait
fi
if [[ -n "\${STALLED:-}" && "$*" == *"${MYSQL_SUITE}" ]]; then
  sleep "$STALL_SEC" & echo "$$ $!" >"$STALLED"
  wait; echo 'the other suite ran to its end' >&2
elif [[ -n "\${STALLED:-}" ]]; then
  until [[ -s "$STALLED" ]]; do sleep 0.02; done
fi
[[ "$*" == *"${WARM_SUITE}" && -n "$WARM_OUT" ]] && printf '%s\\n' "$WARM_OUT"
[[ "$*" == *"${WARM_SUITE}" ]] && exit "$WARM_RC"
[[ "$*" == *"${MYSQL_SUITE}" ]] && exit "$MYSQL_RC"
[[ "$*" == *"${POOL_SUITE}" ]] && exit "$POOL_RC"
exit "$FIDELITY_RC"
`,
  0o755,
)
const kvmDevice = join(tmp, 'kvm')
put(kvmDevice, '')
const dockerBin = join(tmp, 'docker-bin')
put(
  join(dockerBin, 'docker'),
  `#!/usr/bin/env bash
echo "docker $*" >>"$CALLS"
[[ "$1" == info ]] && exit "$INFO_RC"
[[ "$IMAGE" == missing && "$*" == *kovo-worker* ]] && exit 1
[[ "$ENGINES" == missing && "$*" != *kovo-worker* ]] && exit 1
[[ "$1" == images ]] && printf '%s\\n' $BUILT
[[ "$*" == *'-f '* ]] && { [[ "$IMAGE" == fresh ]] && echo ${workerHash} || echo stale; }
exit 0
`,
  0o755,
)

const podmanBin = join(tmp, 'podman-bin')
put(
  join(podmanBin, 'podman'),
  `#!/usr/bin/env bash
[[ "$1" == info ]] && { [[ "$PODMAN" == rootful ]] && echo false || echo true; exit 0; }
[[ "$1 $2" == 'image exists' && "$PODMAN" != no_image ]]
`,
  0o755,
)

interface Host {
  docker: 'up' | 'down' | 'absent'
  /** The kovo-worker image. */
  image: 'fresh' | 'stale' | 'missing'
  /** The images a tagged suite names. */
  engines: 'present' | 'missing'
  /** Whether the stand-in for `/dev/kvm` can be opened. */
  kvm: 'usable' | 'absent'
  /** This host's own Podman: usable, not rootless, or without the images in its store. */
  podman: 'rootless' | 'rootful' | 'no_image' | 'absent'
  warmRc: number
  mysqlRc: number
  poolRc: number
  fidelityRc: number
  /** How long the MySQL suite runs; the other one ends once it started. Null: neither waits. */
  stallSec: number | null
  /** The suites whose failure names its cases in the records of the check; null: it keeps none. */
  named: readonly string[] | null
}
const HOST: Host = {
  docker: 'up',
  image: 'missing',
  engines: 'present',
  kvm: 'usable',
  podman: 'absent',
  warmRc: 0,
  mysqlRc: 0,
  poolRc: 0,
  fidelityRc: 0,
  stallSec: null,
  named: null,
}

/** One case's own repo (at the base commit), script dir, HOME and call log, and the runs over them. */
function newCase(t: TestContext) {
  const home = mkdtempSync(join(tmp, 'case-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'repo')
  cpSync(baseRepo, repo, { recursive: true })
  const calls = join(home, 'calls.log')
  const stalled = join(home, 'stalled')
  const scriptDir = join(home, 'scripts')
  const runner = join(scriptDir, 'lib/merge-docker-suite.mts')
  put(join(scriptDir, 'lib/prefer-mise-node.sh'), 'prefer_mise_node() { :; }\n')
  put(runner, RUNNER_STUB)

  /** `spawnSync` without blocking the cases beside this one; never from inside `repo`, which each command is told. */
  const exec = (cmd: string, args: readonly string[], env: NodeJS.ProcessEnv) =>
    spawnAsync(t, cmd, args, { cwd: process.cwd(), env, signal: t.signal })

  let prepared: { changes: string; tip: string } | undefined

  async function git(...args: string[]): Promise<string> {
    prepared = undefined
    const r = await exec('git', ['-C', repo, ...GIT_ID, ...args], GIT_ENV)
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }

  /** Commit a change to `files` on top of `base` (dropping `removed`) and run the real function over that range. */
  async function gate(
    files: readonly string[],
    host: Partial<Host> = {},
    removed: readonly string[] = [],
    added: Readonly<Record<string, string>> = {},
    from = base,
    lane: 'landing' | 'pre-queue' = 'landing',
  ) {
    const h = { ...HOST, ...host }
    // Host and suite outcomes can vary over the same Git diff. Make that commit once per case.
    const changes = JSON.stringify([from, files, removed, added])
    if (prepared?.changes !== changes) {
      await git('checkout', '-q', '--detach', from)
      for (const [file, text] of Object.entries(added)) put(join(repo, file), text)
      for (const file of files) put(join(repo, file), 'changed\n')
      for (const file of removed) rmSync(join(repo, file))
      await git('add', '-A')
      await git('commit', '-qm', 'tip')
      prepared = { changes, tip: await git('rev-parse', 'HEAD') }
    }
    const { tip } = prepared
    writeFileSync(calls, '')
    const records = join(home, 'records')
    if (h.named) put(join(records, 'named-suites'), h.named.map(s => `${s}\n`).join(''))
    // The caller's shell options and call shape in merge-stream.sh.
    const script = `set -euo pipefail
text="$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$MS")"
eval "\${text//$DEV_KVM/$KVM}"
rc=0; run_docker_fidelity "$REPO" "$BASE" "$TIP" "$LANE" || rc=$?
echo "rc=$rc"
echo "whole=$DOCKER_LANE_WHOLE"
(( rc == 0 )) || echo "failed=\${DOCKER_FAILED_SUITES[*]}"`
    const r = await exec(join(tools, 'bash'), ['-c', script], {
      PATH: [
        ...(h.docker === 'absent' ? [] : [dockerBin]),
        ...(h.podman === 'absent' ? [] : [podmanBin]),
        tools,
      ].join(delimiter),
      PODMAN: h.podman,
      NODE_TEST_CONTEXT: 'child-v8',
      SCRIPT_DIR: scriptDir,
      CALLS: calls,
      MS,
      REPO: repo,
      BASE: from,
      TIP: tip,
      LANE: lane,
      INFO_RC: h.docker === 'up' ? '0' : '1',
      IMAGE: h.image,
      ENGINES: h.engines,
      DEV_KVM: '/dev/kvm',
      KVM: h.kvm === 'usable' ? kvmDevice : join(tmp, 'no-kvm'),
      WARM_RC: String(h.warmRc),
      MYSQL_RC: String(h.mysqlRc),
      POOL_RC: String(h.poolRc),
      FIDELITY_RC: String(h.fidelityRc),
      ...(h.named ? { KOVO_DOCKER_SUITE_RECORDS: records } : {}),
      ...(h.stallSec === null ? {} : { STALLED: stalled, STALL_SEC: String(h.stallSec) }),
    })
    const log = readFileSync(calls, 'utf8').split('\n').filter(Boolean)
    return {
      rc: Number(/^rc=(\d+)$/m.exec(r.stdout)?.[1] ?? -1),
      failed: /^failed=(.*)$/m.exec(r.stdout)?.[1],
      whole: /^whole=(.*)$/m.exec(r.stdout)?.[1],
      err: `${r.stdout}${r.stderr}`,
      calls: log,
      suites: log.filter(line => line.startsWith('node ')),
    }
  }

  return { home, repo, calls, stalled, runner, exec, git, gate }
}

describe('merge-stream.sh run_docker_fidelity', { concurrency: true }, () => {
  // Every file that starts them is asked for at once below, each by its name: one is enough for the exit codes.
  test('a lab fork file runs both isolation suites, and their exit codes are the verdict', async t => {
    const { gate } = newCase(t)
    const pass = await gate([WARM_FILES[0]!])
    assert.equal(pass.rc, 0, pass.err)
    assert.deepEqual(pass.suites.toSorted(), WARM_RUNS)
    for (const failing of [{ warmRc: 1 }, { mysqlRc: 1 }]) {
      const fail = await gate([WARM_FILES[0]!], failing)
      assert.equal(fail.rc, 1, fail.err)
      // The other suite may be stopped before it starts.
      const own = failing.warmRc ? WARM_RUN : MYSQL_RUN
      assert.ok(fail.suites.includes(own), fail.err)
      assert.ok(
        fail.suites.every(run => WARM_RUNS.includes(run)),
        fail.err,
      )
    }
  })

  test('a landing that moves a file away runs the suite that needs its old name', async t => {
    const { repo, git, gate } = newCase(t)
    const text = 'export const backend = 1\n'
    put(join(repo, BOUNDARY_FILE), text)
    await git('add', '-A')
    await git('commit', '-qm', 'the file is there')
    const from = await git('rev-parse', 'HEAD')
    const to = 'src/server/runtime/moved.ts'
    const got = await gate([], { image: 'fresh' }, [BOUNDARY_FILE], { [to]: text }, from)
    // What git says by itself: one file, under its new name.
    assert.equal(await git('diff', '--name-only', from, 'HEAD'), to)
    assert.deepEqual([got.rc, got.suites], [0, [FIDELITY_RUN]], got.err)
  })

  test('one suite failing outranks the other giving no verdict; no verdict alone is 75', async t => {
    const { gate } = newCase(t)
    for (const [warmRc, mysqlRc, rc, failed] of [
      [75, 1, 1, MYSQL_SUITE],
      [1, 75, 1, WARM_SUITE],
      [75, 0, 75, ''],
      [0, 75, 75, ''],
    ] as const) {
      const got = await gate([WARM_FILES[0]!], { warmRc, mysqlRc })
      assert.deepEqual([got.rc, got.failed], [rc, failed], got.err)
    }
  })

  for (const docker of ['down', 'absent'] as const) {
    test(`docker ${docker}: every suite runs on a pool node, whose exit is the verdict and never a skip`, async t => {
      const { repo, runner, gate } = newCase(t)
      const at = `${runner} --lane landing --root ${repo}`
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
        const got = await gate([...WARM_FILES, BOUNDARY_FILE], { docker, warmRc })
        assert.equal(got.rc, warmRc, got.err)
        // A failed suite may stop the other before it is handed over.
        const all = warmRc !== 1 || got.suites.length === 2
        handed(got.suites.slice(0, 2).toSorted(), all ? resets : resets.slice(1))
        handed(got.suites.slice(2), warmRc === 0 ? [boundary] : [])
        for (const named of WARM_FILES) assert.ok(got.err.includes(named), got.err)
      }
      for (const fidelityRc of [0, 1, 75]) {
        const got = await gate([BOUNDARY_FILE], { docker, fidelityRc })
        assert.equal(got.rc, fidelityRc, got.err)
        handed(got.suites, [boundary])
      }
    })
  }

  test('a pool suite is asked for in the lane its caller states, and no lane is no verdict', async t => {
    const { repo, runner, gate } = newCase(t)
    for (const lane of ['landing', 'pre-queue'] as const) {
      // A lab file, a pool file and a boundary file: every way to a pool node.
      const files = [WARM_FILES[0]!, POOL_SUITE, BOUNDARY_FILE]
      const got = await gate(files, { docker: 'down' }, [], {}, base, lane)
      assert.equal(got.rc, 0, got.err)
      assert.equal(got.suites.length, 4, got.suites.join('\n'))
      for (const run of got.suites)
        assert.ok(run.includes(` ${runner} --lane ${lane} --root ${repo} `), run)
    }
    const args = ['--lane', '', '--root', repo, '--images', 'x', '--test', WARM_SUITE]
    const r = spawnSync(process.execPath, [SUITE_RUNNER, ...args], { encoding: 'utf8' })
    assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
    assert.match(r.stderr, /usage: .*--lane <landing\|pre-queue>/)
  })

  test('each landing in merge-stream.sh states the landing lane', () => {
    const calls = readFileSync(MS, 'utf8').match(/^ *run_docker_fidelity "\$.*$/gm) ?? []
    assert.equal(calls.length, 2, calls.join('\n'))
    for (const call of calls) assert.match(call, /" landing \|\| /)
  })

  for (const docker of ['up', 'down'] as const)
    test(`the first suite that fails stops the one still running (docker ${docker})`, async t => {
      const { stalled, gate } = newCase(t)
      const edited = { [WARM_SUITE]: `${tagged(PG_IMAGES)}// edited\n` }
      const processes = () => readFileSync(stalled, 'utf8').trim().split(' ')
      // Its own exit 1, and on a pool node its own second timeout.
      for (const warmRc of docker === 'up' ? [1] : [1, SUITE_TIMED_OUT_EXIT]) {
        rmSync(stalled, { force: true })
        const at = Date.now()
        const got = await gate([], { docker, warmRc, stallSec: 1000 }, [], edited)
        assert.deepEqual([got.rc, got.failed], [1, WARM_SUITE], got.err)
        assert.ok(Date.now() - at < TRAIN_CHILD_KILL_AFTER_MS, 'ended by SIGTERM, not by SIGKILL')
        assert.deepEqual(
          processes().map(pid => existsSync(`/proc/${pid}`)),
          [false, false],
        )
        assert.ok(got.err.includes(`${WARM_SUITE} failed; stopping ${MYSQL_SUITE}`), got.err)
      }
    })

  test('a failure with named cases stops nothing, in the later lanes too; any other failure still does', async t => {
    const { gate } = newCase(t)
    const files = [WARM_FILES[0]!, POOL_FILES[0][0]] // all three lanes
    const on = { docker: 'down', warmRc: 1, stallSec: 0.3 } as const
    const all = await gate(files, { ...on, poolRc: 1, named: [WARM_SUITE, POOL_SUITE] })
    const failed = `${POOL_SUITE} ${WARM_SUITE}`
    assert.deepEqual([all.rc, all.failed, all.whole], [1, failed, '1'], all.err)
    assert.equal(all.suites.length, 4, all.suites.join('\n'))
    assert.match(all.err, /the other suite ran to its end/)
    assert.doesNotMatch(all.err, /; stopping /)
    // No later lane starts after one that failed without names or had no verdict.
    for (const over of [{ mysqlRc: 1 }, { mysqlRc: 75 }]) {
      const got = await gate(files, { ...on, ...over, named: [WARM_SUITE] })
      assert.deepEqual([got.rc, got.whole, got.suites.length], [1, '0', 2], got.err)
    }
    const none = await gate(files, { ...on, stallSec: 1000, named: [] })
    assert.deepEqual([none.rc, none.failed, none.whole], [1, WARM_SUITE, '0'], none.err)
    assert.ok(none.err.includes(`${WARM_SUITE} failed; stopping ${MYSQL_SUITE}`), none.err)
  })

  test('a suite without a verdict stops nothing: the others run to their end', async t => {
    const { gate } = newCase(t)
    // A missing node or image, a lost transport; a suite killed on its host; a timeout the diff does not own.
    for (const [warmRc, rc] of [
      [INFRA_FAULT_EXIT, INFRA_FAULT_EXIT],
      [137, 137],
      [SUITE_TIMED_OUT_EXIT, INFRA_FAULT_EXIT],
    ] as const) {
      const got = await gate([WARM_FILES[0]!], { docker: 'down', warmRc, stallSec: 0.3 })
      assert.equal(got.rc, rc, got.err)
      assert.match(got.err, /the other suite ran to its end/)
      assert.doesNotMatch(got.err, /; stopping /)
    }
    // Its failure still counts when it comes after one without a verdict.
    const late = await gate([WARM_FILES[0]!], {
      docker: 'down',
      warmRc: 75,
      mysqlRc: 1,
      stallSec: 0.3,
    })
    assert.deepEqual([late.rc, late.failed], [1, MYSQL_SUITE], late.err)
  })

  test('a suite that ran out of time on two nodes fails the diff that changes it, and is no verdict on another', async t => {
    const { gate } = newCase(t)
    const hung = SUITE_TIMED_OUT_EXIT
    const edited = { [WARM_SUITE]: `${tagged(PG_IMAGES)}// edited\n` }
    const own = await gate([], { docker: 'down', warmRc: hung }, [], edited)
    assert.deepEqual([own.rc, own.failed], [1, WARM_SUITE], own.err)
    assert.match(own.err, /^merge-stream: \S+ ran out of time on two nodes .*; failing closed$/m)
    const others = await gate([WARM_FILES[0]!], { docker: 'down', warmRc: hung })
    assert.deepEqual([others.rc, others.failed], [INFRA_FAULT_EXIT, ''], others.err)
    assert.match(others.err, /^merge-stream: \S+ ran out of time on two nodes .*; no verdict$/m)
    // Another suite that hangs beside the edited one is not the diff's.
    const beside = await gate([], { docker: 'down', mysqlRc: hung }, [], edited)
    assert.deepEqual([beside.rc, beside.failed], [INFRA_FAULT_EXIT, ''], beside.err)
    // The two suites that run by path answer the same way.
    const wipe = await gate([POOL_SUITE], { docker: 'down', poolRc: hung })
    assert.deepEqual([wipe.rc, wipe.failed], [1, POOL_SUITE], wipe.err)
    for (const [file, rc] of [
      [FIDELITY_SUITE, 1],
      [BOUNDARY_FILE, INFRA_FAULT_EXIT],
    ] as const) {
      const boundary = await gate([file], { docker: 'down', fidelityRc: hung })
      assert.equal(boundary.rc, rc, boundary.err)
    }
  })

  test('a suite that failed, timed out or was lost on a node runs once more, on another, whose answer stands; nothing else is repeated', () => {
    const exited = (code: number, node: string | null): RowToolOutcome => ({
      ...{ kind: 'failed', detail: `exited ${code}`, node, output: '' },
      exit: { kind: 'exited', code },
    })
    const unplaced = (detail: string, lostNode: string | null): RowToolOutcome => ({
      ...{ kind: 'unplaced', detail, cause: 'routing', lostNode },
    })
    const never = unplaced('no node', null)
    const lost = (node: string) => unplaced(`${node} unreachable`, node)
    const infra = (node: string | null) => exited(INFRA_FAULT_EXIT, node)
    const hung = (node: string | null) => exited(SUITE_TIMED_OUT_EXIT, node)
    const passed = (node: string | null): RowToolOutcome => ({ kind: 'passed', node, output: '' })
    const cutOff: RowToolOutcome = {
      ...{ kind: 'failed', detail: '', node: 'b', output: '' },
      exit: { kind: 'timed_out', detail: '' },
    }
    const killed: RowToolOutcome = { ...cutOff, exit: { kind: 'signaled', signal: 'unknown' } }
    const gone = (outcome: string, decides: string) =>
      `${line('b', 'no_verdict', outcome, decides)} first_reason="a unreachable"`
    const why75 = `row tool: exit ${INFRA_FAULT_EXIT} (infra fault, no verdict; retry elsewhere): exited ${INFRA_FAULT_EXIT}`
    const gone75 = (outcome: string, decides: string) =>
      `${line('b', 'no_verdict', outcome, decides)} first_reason="${why75}"`
    const line = (to: string, first: string, outcome: string, decides: string) =>
      `RETRY suite=s from=a to=${to} first=${first} outcome=${outcome} decides=${decides}`
    const skipped = (first: string, decides: string) =>
      `RETRY_SKIPPED suite=s from=a first=${first} decides=${decides}`
    const noVerdict = (first: string, decides: string) => line('b', first, 'no_verdict', decides)
    for (const [runs, kind, avoided, said] of [
      // A failure: a pass elsewhere clears it, a second failure or no second result leaves it.
      [
        [exited(1, 'a'), passed('b')],
        ...['passed', [null, 'a'], line('b', 'failed', 'passed', 'host_cleared')],
      ],
      [
        [exited(1, 'a'), exited(1, 'b')],
        ...['failed', [null, 'a'], line('b', 'failed', 'failed', 'failed_again')],
      ],
      [
        [exited(1, 'a'), hung('b')],
        ...['failed', [null, 'a'], line('b', 'failed', 'suite_timed_out', 'first_failure')],
      ],
      [[exited(1, 'a'), never], 'failed', [null, 'a'], skipped('failed', 'first_failure')],
      [
        [exited(1, 'a'), lost('b')],
        ...['failed', [null, 'a'], noVerdict('failed', 'first_failure')],
      ],
      [
        [exited(1, 'a'), exited(INFRA_FAULT_EXIT, 'b')],
        ...['failed', [null, 'a'], noVerdict('failed', 'first_failure')],
      ],
      [[exited(1, 'a'), cutOff], 'failed', [null, 'a'], noVerdict('failed', 'first_failure')],
      [
        [hung('a'), hung('b')],
        ...['suite_timed_out', [null, 'a']],
        line('b', 'suite_timed_out', 'suite_timed_out', 'timed_out_again'),
      ],
      [
        [hung('a'), passed('b')],
        ...['passed', [null, 'a'], line('b', 'suite_timed_out', 'passed', 'host_cleared')],
      ],
      [
        [hung('a'), exited(1, 'b')],
        ...['failed', [null, 'a'], line('b', 'suite_timed_out', 'failed', 'failed_again')],
      ],
      [[hung('a'), never], 'no_verdict', [null, 'a'], skipped('suite_timed_out', 'no_verdict')],
      [
        [hung('a'), exited(INFRA_FAULT_EXIT, 'b')],
        ...['no_verdict', [null, 'a'], noVerdict('suite_timed_out', 'no_verdict')],
      ],
      // Its worker was lost, or gave exit 75: the second run decides alone, and one timeout is no verdict.
      [[lost('a'), passed('b')], 'passed', [null, 'a'], gone('passed', 'host_cleared')],
      [[lost('a'), exited(1, 'b')], 'failed', [null, 'a'], gone('failed', 'second_failure')],
      [[lost('a'), lost('b')], 'no_verdict', [null, 'a'], gone('no_verdict', 'no_verdict')],
      [[lost('a'), hung('b')], 'no_verdict', [null, 'a'], gone('suite_timed_out', 'no_verdict')],
      [
        [lost('a'), never],
        ...['no_verdict', [null, 'a']],
        `${skipped('no_verdict', 'no_verdict')} first_reason="a unreachable"`,
      ],
      [[infra('a'), passed('b')], 'passed', [null, 'a'], gone75('passed', 'host_cleared')],
      [[infra('a'), exited(1, 'b')], 'failed', [null, 'a'], gone75('failed', 'second_failure')],
      [[infra('a'), infra('b')], 'no_verdict', [null, 'a'], gone75('no_verdict', 'no_verdict')],
      [[never], 'no_verdict', [null], ''],
      [[infra(null)], 'no_verdict', [null], ''],
      [[killed], 'no_verdict', [null], ''],
      // The wait itself ran out, or this host is the only one: nobody attests that the suite had its time twice.
      [[cutOff], 'no_verdict', [null], ''],
      [[hung(null)], 'no_verdict', [null], ''],
      [[exited(1, null)], 'failed', [null], ''],
      [[passed('a')], 'passed', [null], ''],
    ] as [RowToolOutcome[], string, (string | null)[], string][]) {
      const asked: (string | null)[] = []
      const lines: string[] = []
      const got = runSuiteOnTwoNodes(
        's',
        'pool',
        avoid => runs[asked.push(avoid) - 1] ?? assert.fail('a third run'),
        l => lines.push(l.replace(/^.*CROSS_HOST_/, '').replace(/ (?:lost|reason)=".*"$/, '')),
      )
      assert.deepEqual([got.kind, asked, lines], [kind, avoided, said ? [said] : []])
    }
    // First on a tests-only Mac: its failure needs a worker that finds the same.
    for (const [second, kind] of [
      [never, 'no_verdict'],
      [lost('b'), 'no_verdict'],
      [infra('b'), 'no_verdict'],
      [cutOff, 'no_verdict'],
      [hung('b'), 'no_verdict'],
      [exited(1, 'b'), 'failed'],
      [passed('b'), 'passed'],
    ] as [RowToolOutcome, string][]) {
      const run = (avoid: string | null) => (avoid === null ? exited(1, 'mac') : second)
      assert.equal(runSuiteOnTwoNodes('s', 'tests_only', run, () => {}).kind, kind)
    }
  })

  /** Which of the processes a hung suite recorded in `pids` still run; they are ended here. */
  const outlived = (pids: string): number[] => {
    const started = readFileSync(pids, 'utf8').split('\n').filter(Boolean).map(Number)
    assert.equal(started.length, 3, 'the suite, a child, and a child in a session of its own')
    const alive = started.filter(pid => {
      try {
        // An ended child nobody reaped yet is no running process.
        return !/^State:\s+Z/m.test(readFileSync(`/proc/${pid}/status`, 'utf8'))
      } catch {
        return false
      }
    })
    for (const pid of alive) process.kill(pid, 'SIGKILL')
    return alive
  }

  test('the node ends a hung suite before the wait for it is over, with every process it started', async t => {
    const { home, repo, calls, exec } = newCase(t)
    // The real `timeout`, its limit cut to a second: the limit it was given is the case's evidence.
    const bin = join(home, 'bin')
    const [limits, pids] = [join(home, 'limits'), join(home, 'pids')] as const
    const cut = `#!/usr/bin/env bash\necho "$1 $2 $3" >>"$LIMITS"\nexec "$REAL" "$1" "$2" 1 "\${@:4}"\n`
    put(join(bin, 'timeout'), cut, 0o755)
    const argv = [
      '--lane',
      'landing',
      '--root',
      repo,
      '--images',
      'postgres:16-alpine',
      '--test',
      WARM_SUITE,
    ]
    const r = await exec(process.execPath, [SUITE_RUNNER, ...argv], {
      ...{ ...process.env, NODE_TEST_CONTEXT: 'child-v8' },
      PATH: [bin, dockerBin, tools].join(delimiter),
      ...{ HOME: home, KOVO_STATE_DIR: join(home, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
      ...{ INFO_RC: '0', IMAGE: 'stale', WARM_RC: '0', HANG: pids },
      ...{ LIMITS: limits, REAL: onPath('timeout') },
    })
    assert.deepEqual(outlived(pids), [])
    assert.equal(r.status, INFRA_FAULT_EXIT, r.stderr)
    assert.match(r.stderr, new RegExp(`exited ${SUITE_TIMED_OUT_EXIT}: .*the output so far`))
    const asked = readFileSync(limits, 'utf8').trim().split('\n')
    // The suite's own limit, and that of the sweep once it was ended.
    assert.equal(asked.length, 2, asked.join('\n'))
    const spent = asked.map(line => {
      const given = /^--signal=TERM --kill-after=(\d+) (\d+)$/.exec(line)
      const [killAfter, limit] = [Number(given?.[1]), Number(given?.[2])]
      assert.ok(limit > 0 && killAfter > 0, line)
      return limit + killAfter
    })
    const all = spent.reduce((sum, sec) => sum + sec, 0)
    assert.ok(all * 1000 < KERNEL_REVIEW_CHILD_TIMEOUT_MS, asked.join('\n'))
  })

  test('a suite the node left too little time is ended without a verdict; an abort ends its processes too', async t => {
    const { home, repo, calls, exec } = newCase(t)
    const pids = join(home, 'pids')
    const bin = join(home, 'bin')
    // KILL follows TERM within a second.
    const cut = `#!/usr/bin/env bash\nexec "$REAL" "$1" --kill-after=1 "\${@:3}"\n`
    put(join(bin, 'timeout'), cut, 0o755)
    const abortOnceStarted = `"$@" & run=$!
until [[ "$(grep -c . "$HANG")" == 3 ]]; do sleep 0.05; done
kill -s TERM "$run"; wait "$run"`
    const run = async (
      leftSec: number,
      on: { abort?: true; ignoresTerm?: true; beside?: true } = {},
    ) => {
      writeFileSync(calls, '')
      writeFileSync(pids, '')
      const script = ['bash', '-c', RUN_SUITE, 'suite', WARM_SUITE, '0', '0', 'postgres:16-alpine']
      const [cmd, ...args] = on.abort
        ? ['bash', '-c', abortOnceStarted, 'abort', ...script]
        : script
      const deadline = Math.floor(Date.now() / 1000) + leftSec
      // Another suite runs on the node all the while.
      const lock = join(home, '.cache/kovo/docker-suites.lock')
      const beside = on.beside ? [onPath('flock'), '--shared', lock] : []
      const r = await exec('env', ['-C', repo, ...beside, cmd!, ...args], {
        PATH: [bin, dockerBin, tools].join(delimiter),
        ...{ HOME: home, CALLS: calls, REAL: onPath('timeout'), INFO_RC: '0', IMAGE: 'stale' },
        ...{ HANG: pids, IGNORES_TERM: on.ignoresTerm ? '1' : '', WARM_RC: '0' },
        [ROW_TOOL_DEADLINE_ENV]: String(deadline),
      })
      const sweeps = readFileSync(calls, 'utf8')
        .split('\n')
        .filter(l => l.startsWith('sweep '))
      return { rc: r.status, err: r.stderr, sweeps }
    }
    /** Before the suite starts, and once every process of the suite that was stopped is gone. */
    const bothSweeps = ['sweep docker started=0 alive=0', 'sweep docker started=3 alive=0']
    const reserve = KERNEL_REVIEW_CHILD_TIMEOUT_MS / 1000 / 10
    for (const on of [{}, { ignoresTerm: true }] as const) {
      const squeezed = await run(reserve + 2, on)
      assert.deepEqual(outlived(pids), [], squeezed.err)
      assert.equal(squeezed.rc, INFRA_FAULT_EXIT, squeezed.err)
      assert.match(squeezed.err, /the suite was ended after its \d s/)
      assert.deepEqual(squeezed.sweeps, bothSweeps)
    }
    const beside = await run(reserve + 2, { beside: true })
    assert.deepEqual([beside.rc, beside.sweeps], [INFRA_FAULT_EXIT, []], beside.err)
    const aborted = await run(2 * reserve, { abort: true })
    assert.deepEqual(outlived(pids), [], aborted.err)
    assert.equal(aborted.rc, 143, aborted.err)
    assert.match(aborted.err, /^the output so far$/m)
    assert.deepEqual(aborted.sweeps, bothSweeps)
    // Beside another suite, only what its own processes owned is swept, once they are gone.
    const gaveWay = await run(2 * reserve, { abort: true, beside: true })
    const own = readFileSync(pids, 'utf8').split('\n').filter(Boolean)
    assert.deepEqual(outlived(pids), [], gaveWay.err)
    assert.equal(gaveWay.rc, 143, gaveWay.err)
    assert.equal(gaveWay.sweeps.length, 1, gaveWay.sweeps.join('\n'))
    const swept = /^sweep --pids ([\d ]+) docker started=3 alive=0$/.exec(gaveWay.sweeps[0] ?? '')
    const named = (swept?.[1] ?? '').split(' ')
    assert.deepEqual(
      own.filter(pid => !named.includes(pid)),
      [],
      gaveWay.sweeps[0],
    )
    const late = await run(reserve)
    assert.deepEqual([late.rc, readFileSync(pids, 'utf8')], [INFRA_FAULT_EXIT, ''], late.err)
    assert.match(late.err, /no time left to run the suite/)
  })

  test('no Docker daemon and no pool runner beside the script: no verdict (75)', async t => {
    const { runner, gate } = newCase(t)
    rmSync(runner)
    const got = await gate(WARM_FILES, { docker: 'absent' })
    assert.equal(got.rc, 75, got.err)
    assert.deepEqual(got.suites, [])
  })

  test('the pool runner reads the suite exit; a missing daemon or image is no verdict, never a pass or a failure', async t => {
    const { home, repo, calls, exec } = newCase(t)
    const run = async (
      host: Partial<Host>,
      images = 'postgres:16-alpine node:24-bookworm-slim',
      sweepRc = '0',
    ) => {
      const h = { ...HOST, ...host }
      writeFileSync(calls, '')
      const r = await exec(
        process.execPath,
        [
          SUITE_RUNNER,
          '--lane',
          'landing',
          '--root',
          repo,
          '--images',
          images,
          '--test',
          WARM_SUITE,
        ],
        {
          ...process.env,
          PATH: `${h.docker === 'absent' ? '' : `${dockerBin}${delimiter}`}${tools}`,
          HOME: home,
          KOVO_STATE_DIR: join(home, 'state'),
          KOVO_POOL_OFF: '1',
          NODE_TEST_CONTEXT: 'child-v8',
          CALLS: calls,
          SWEEP_RC: sweepRc,
          INFO_RC: h.docker === 'up' ? '0' : '1',
          IMAGE: h.image,
          ENGINES: h.engines,
          WARM_RC: String(h.warmRc),
          WARM_OUT: [
            '✔ a',
            '✖ b (3ms)',
            '✖ failing tests:',
            '',
            'test at tests/b.test.ts:223:3',
            '✖ b (3ms)',
            '  Error: the cause',
            ...Array.from({ length: 9 }, (_, i) => `      at f${i} (x.ts:1:1)`),
            "    code: 'ERR_ASSERTION',",
            '    actual: 1,',
            '    expected: 2,',
            "    diff: 'simple'",
            '  }',
          ].join('\n'),
          FIDELITY_RC: '0',
        },
      )
      const suites = readFileSync(calls, 'utf8')
        .split('\n')
        .filter(l => l.startsWith('node '))
      return { rc: r.status, suites, err: r.stderr }
    }
    for (const warmRc of [0, 1]) {
      const got = await run({ warmRc })
      assert.equal(got.rc, warmRc, got.err)
      const unswept = await run({ warmRc }, undefined, '1')
      assert.deepEqual([unswept.rc, unswept.suites], [warmRc, [WARM_RUN]], unswept.err)
      if (warmRc === 1) assert.match(unswept.err, /the owner sweep failed on /)
      assert.deepEqual(got.suites, [WARM_RUN])
      const report = got.err.split('\n').find(l => l.startsWith('merge-docker-suite: '))
      if (warmRc === 0) assert.equal(report, undefined)
      else
        assert.match(
          report ?? '',
          /^merge-docker-suite: \S+ failed: ✖ b \(3ms\)\|  Error: the cause\| +actual: 1,\| +expected: 2,$/,
        )
    }
    for (const [host, why] of [
      [{ docker: 'down' }, /no Docker daemon/],
      [{ docker: 'absent' }, /no Docker daemon/],
      [{ engines: 'missing' }, /image postgres:16-alpine is missing/],
    ] as const) {
      const got = await run(host)
      assert.equal(got.rc, 75, got.err)
      assert.deepEqual(got.suites, [])
      assert.match(got.err, why)
    }
  })

  test('the pool runner requires KVM of a suite tagged for it, and a node without it is no verdict', async t => {
    const { home, repo, calls, git, exec } = newCase(t)
    const usable = (() => {
      try {
        accessSync('/dev/kvm', constants.R_OK | constants.W_OK)
        return true
      } catch {
        return false
      }
    })()
    const suite = 'tests/guest-docker.test.ts'
    await git('checkout', '-q', '--detach', base)
    put(join(repo, suite), guest('postgres:16-alpine'))
    await git('add', '-A')
    await git('commit', '-qm', 'a suite that boots guests')
    writeFileSync(calls, '')
    const argv = [
      '--lane',
      'landing',
      '--root',
      repo,
      '--images',
      'postgres:16-alpine',
      '--require-kvm',
      '--test',
      suite,
    ]
    const env = {
      ...{ ...process.env, NODE_TEST_CONTEXT: 'child-v8', KOVO_REQUIRE_KVM_TESTS: undefined },
      PATH: `${dockerBin}${delimiter}${tools}`,
      ...{ HOME: home, KOVO_STATE_DIR: join(home, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
      ...{ INFO_RC: '0', IMAGE: 'stale', WARM_RC: '0', FIDELITY_RC: '0' },
    }
    const r = await exec(process.execPath, [SUITE_RUNNER, ...argv], env)
    const suites = readFileSync(calls, 'utf8')
      .split('\n')
      .filter(l => l.startsWith('node '))
    assert.equal(r.status, usable ? 0 : 75, r.stderr)
    assert.deepEqual(suites, usable ? [`node require=1 context=unset --test ${suite} kvm=1`] : [])
    if (!usable) assert.match(r.stderr, /no usable \/dev\/kvm/)
  })

  test("the tree's worker image is the node's own when fresh, else one built under its own tag; no image is 75", async t => {
    const { home, repo, calls, git, exec } = newCase(t)
    const own = `kovo-worker:src-${workerHash.slice(0, 12)}`
    const run = async (image: Host['image'], buildRc = 0) => {
      writeFileSync(calls, '')
      const argv = [
        '--lane',
        'landing',
        '--root',
        repo,
        '--images',
        'kovo-worker:tree',
        '--test',
        FIDELITY_SUITE,
      ]
      const env = {
        ...process.env,
        PATH: `${dockerBin}${delimiter}${tools}`,
        ...{ HOME: home, KOVO_STATE_DIR: join(home, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
        ...{
          INFO_RC: '0',
          IMAGE: image,
          WARM_RC: '0',
          FIDELITY_RC: '0',
          BUILD_RC: String(buildRc),
        },
      }
      const r = await exec(process.execPath, [SUITE_RUNNER, ...argv], env)
      const log = readFileSync(calls, 'utf8').split('\n')
      return { rc: r.status, err: r.stderr, log: log.filter(l => /^(?:build|node) /.test(l)) }
    }
    await git('checkout', '-q', '--detach', base)
    const suite = `node require=1 context=unset --test ${FIDELITY_SUITE} image=`
    const fresh = await run('fresh')
    assert.equal(fresh.rc, 0, fresh.err)
    assert.deepEqual(fresh.log, [`${suite}kovo-worker:v4`])
    const stale = await run('stale')
    assert.equal(stale.rc, 0, stale.err)
    assert.deepEqual(stale.log, [`build --tag ${own}`, `${suite}${own}`])
    const broken = await run('stale', 1)
    assert.equal(broken.rc, 75, broken.err)
    assert.deepEqual(broken.log, [`build --tag ${own}`])
    assert.match(broken.err, /no worker image of this tree/)
  })

  test("another tree's image goes only when no suite on the node may be about to start it", async t => {
    const { home, repo, calls, git, exec } = newCase(t)
    const [own, other] = [`kovo-worker:src-${workerHash.slice(0, 12)}`, 'kovo-worker:src-0ther']
    const removals = async (under: readonly string[]) => {
      writeFileSync(calls, '')
      const argv = [
        '--lane',
        'landing',
        '--root',
        repo,
        '--images',
        'kovo-worker:tree',
        '--test',
        FIDELITY_SUITE,
      ]
      const env = {
        ...process.env,
        PATH: `${dockerBin}${delimiter}${tools}`,
        ...{ HOME: home, KOVO_STATE_DIR: join(home, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
        ...{ INFO_RC: '0', IMAGE: 'fresh', FIDELITY_RC: '0' },
        BUILT: `kovo-worker:v4 ${own} ${other}`,
      }
      const [cmd, ...args] = [...under, process.execPath, SUITE_RUNNER, ...argv]
      const r = await exec(cmd!, args, env)
      assert.equal(r.status, 0, r.stderr)
      const log = readFileSync(calls, 'utf8').split('\n')
      return log.filter(l => l.startsWith('docker image rm'))
    }
    await git('checkout', '-q', '--detach', base)
    // A suite of another landing holds the lock from the choice of its image to its end.
    const lock = join(home, '.cache/kovo/worker-src-images.lock')
    mkdirSync(dirname(lock), { recursive: true })
    assert.deepEqual(await removals(['flock', '--shared', lock]), [])
    assert.deepEqual(await removals([]), [`docker image rm ${other}`])
  })

  const GUEST_SUITE = 'tests/guest-clone-docker.test.ts'

  test('a suite tagged for KVM is told to require it here, and goes to a pool node when this host has none', async t => {
    const { repo, runner, gate } = newCase(t)
    const added = { [GUEST_SUITE]: guest('postgres:16-alpine') }
    const here = await gate([WARM_FILES[0]!], {}, [], added)
    assert.equal(here.rc, 0, here.err)
    assert.deepEqual(
      here.suites.toSorted(),
      [`node require=1 context=unset --test ${GUEST_SUITE} kvm=1`, ...WARM_RUNS].toSorted(),
    )
    for (const fidelityRc of [0, 1, 75]) {
      const away = await gate([WARM_FILES[0]!], { kvm: 'absent', fidelityRc }, [], added)
      assert.equal(away.rc, fidelityRc, away.err)
      const [handed, ...others] = away.suites.toSorted((a, b) =>
        a.includes(runner) ? -1 : b.includes(runner) ? 1 : 0,
      )
      const args = `--lane landing --root ${repo} --images postgres:16-alpine --require-kvm --test ${GUEST_SUITE}`
      assert.ok(handed?.endsWith(` ${runner} ${args}`), away.suites.join('\n'))
      assert.ok(
        others.every(run => WARM_RUNS.includes(run)),
        'the other suites need no KVM',
      )
      // A failed guest suite may stop one before it starts.
      if (fidelityRc !== 1) assert.equal(others.length, WARM_RUNS.length)
    }
    rmSync(runner)
    const nowhere = await gate([WARM_FILES[0]!], { kvm: 'absent' }, [], added)
    assert.equal(nowhere.rc, 75, nowhere.err)
    assert.match(nowhere.err, /no usable \S+ for tests\/guest-clone-docker\.test\.ts/)
    assert.ok(!nowhere.suites.some(run => run.includes(GUEST_SUITE)), 'never a run that would skip')
  })

  test('a suite tagged for Podman runs here only on a usable rootless Podman, else on a pool node that must have it', async t => {
    const { repo, runner, gate } = newCase(t)
    const added = { [GUEST_SUITE]: podmanGuest('postgres:16-alpine') }
    const here = await gate([WARM_FILES[0]!], { podman: 'rootless' }, [], added)
    assert.equal(here.rc, 0, here.err)
    assert.ok(here.suites.includes(`node require=1 context=unset --test ${GUEST_SUITE} kvm=1`))
    const args = `--lane landing --root ${repo} --images postgres:16-alpine --require-kvm --require-podman --test ${GUEST_SUITE}`
    for (const podman of ['absent', 'rootful', 'no_image'] as const) {
      const away = await gate([WARM_FILES[0]!], { podman }, [], added)
      assert.equal(away.rc, 0, away.err)
      const handed = away.suites.filter(run => run.includes(runner))
      assert.equal(handed.length, 1, `${podman}: ${away.suites.join('\n')}`)
      assert.ok(handed[0]!.endsWith(` ${runner} ${args}`), handed[0])
    }
  })

  test('the pool runner gives no verdict on a node whose Podman is absent, not rootless or lacks an image', async t => {
    const { home, repo, calls, git, exec } = newCase(t)
    await git('checkout', '-q', '--detach', base)
    const run = async (podman: Host['podman']) => {
      writeFileSync(calls, '')
      const argv = [
        '--lane',
        'landing',
        '--root',
        repo,
        '--images',
        'postgres:16-alpine',
        '--require-podman',
      ]
      const r = await exec(process.execPath, [SUITE_RUNNER, ...argv, '--test', WARM_SUITE], {
        ...{ ...process.env, NODE_TEST_CONTEXT: 'child-v8' },
        PATH: [dockerBin, ...(podman === 'absent' ? [] : [podmanBin]), tools].join(delimiter),
        ...{ HOME: home, KOVO_STATE_DIR: join(home, 'state'), KOVO_POOL_OFF: '1', CALLS: calls },
        ...{ INFO_RC: '0', IMAGE: 'stale', WARM_RC: '0', FIDELITY_RC: '0', PODMAN: podman },
      })
      const log = readFileSync(calls, 'utf8').split('\n')
      const suites = log.filter(l => l.startsWith('node '))
      const sweeps = log.filter(l => l.startsWith('sweep '))
      return { rc: r.status, suites, sweeps, err: r.stderr }
    }
    const usable = await run('rootless')
    assert.deepEqual([usable.rc, usable.suites], [0, [WARM_RUN]], usable.err)
    assert.deepEqual(usable.sweeps, ['sweep docker podman started= alive=0'])
    for (const [podman, why] of [
      ['absent', /no usable rootless Podman/],
      ['rootful', /no usable rootless Podman/],
      ['no_image', /image postgres:16-alpine is missing from Podman/],
    ] as const) {
      const got = await run(podman)
      assert.deepEqual([got.rc, got.suites], [75, []], got.err)
      assert.match(got.err, why)
    }
  })

  test('a diff that drops the KVM tag of a suite still runs its guests', async t => {
    const { repo, git, gate } = newCase(t)
    await git('checkout', '-q', '--detach', base)
    put(join(repo, GUEST_SUITE), guest('postgres:16-alpine'))
    await git('add', '-A')
    await git('commit', '-qm', 'a suite that boots guests')
    const from = await git('rev-parse', 'HEAD')
    const got = await gate([], {}, [], { [GUEST_SUITE]: tagged('postgres:16-alpine') }, from)
    assert.equal(got.rc, 0, got.err)
    assert.ok(
      got.suites.includes(`node require=1 context=unset --test ${GUEST_SUITE} kvm=1`),
      got.err,
    )
  })

  test('a diff to a tagged suite alone runs the tagged suites; one to any other test runs none', async t => {
    const { gate } = newCase(t)
    const edited = await gate([], {}, [], { [WARM_SUITE]: `${tagged(PG_IMAGES)}// edited\n` })
    assert.equal(edited.rc, 0, edited.err)
    assert.deepEqual(edited.suites.toSorted(), WARM_RUNS)
    assert.ok(edited.err.includes(`docker resets (${WARM_SUITE})`), edited.err)
    const mjs = 'tests/stand-in-docker.test.mjs'
    const inMjs = await gate([], {}, [], { [mjs]: tagged('node:24-alpine') })
    assert.equal(inMjs.rc, 0, inMjs.err)
    assert.deepEqual(
      inMjs.suites.toSorted(),
      [`node require=1 context=unset --test ${mjs}`, ...WARM_RUNS].toSorted(),
    )
    assert.ok(inMjs.err.includes(`docker resets (${mjs})`), inMjs.err)
    const other = await gate(['tests/plain.test.ts', 'tests/plain.test.mjs'])
    assert.deepEqual([other.rc, other.calls], [0, []], other.err)
  })

  test('a Docker host without an image a suite names hands that suite to a pool node, never a failure of the diff', async t => {
    const { runner, gate } = newCase(t)
    const got = await gate([WARM_FILES[0]!], { engines: 'missing' })
    assert.equal(got.rc, 0, got.err)
    assert.equal(got.suites.length, 2)
    for (const run of got.suites) assert.ok(run.includes(` ${runner} --lane landing --root `), run)
  })

  test('a merged tree without the isolation suite fails closed', async t => {
    const { gate } = newCase(t)
    const got = await gate([WARM_FILES[0]!], {}, [WARM_SUITE])
    assert.deepEqual([got.rc, got.failed], [1, WARM_SUITE], got.err)
    // The MySQL suite may be stopped before it starts.
    assert.ok(
      got.suites.every(run => run === MYSQL_RUN),
      got.err,
    )
    assert.match(got.err, /lab-fork-pg-isolation-docker\.test\.ts missing from the merged tree/)
  })

  test('a diff cannot drop a suite by untagging it, and a new tagged suite runs without a list to edit', async t => {
    const { gate } = newCase(t)
    const untagged = await gate([WARM_FILES[0]!, MYSQL_SUITE])
    assert.equal(untagged.rc, 0, untagged.err)
    assert.deepEqual(untagged.suites.toSorted(), WARM_RUNS)
    const added = 'tests/another-engine-docker.test.ts'
    // A test that only quotes the tag (as this file does) is no suite.
    const quoted = "const t = '/**\\n * @landing-docker-images x\\n */'\n"
    const more = await gate([WARM_FILES[0]!], {}, [], {
      [added]: tagged('sqlite:1'),
      'tests/quotes-the-tag.test.ts': quoted,
    })
    assert.equal(more.rc, 0, more.err)
    assert.deepEqual(
      more.suites.toSorted(),
      [`node require=1 context=unset --test ${added}`, ...WARM_RUNS].toSorted(),
    )
  })

  test('no tagged suite at either end fails closed', async t => {
    const { repo, git, gate } = newCase(t)
    await git('checkout', '-q', '--detach', base)
    for (const suite of [WARM_SUITE, MYSQL_SUITE]) rmSync(join(repo, suite))
    await git('commit', '-qam', 'no suites')
    const got = await gate([WARM_FILES[0]!], {}, [], {}, await git('rev-parse', 'HEAD'))
    assert.deepEqual([got.rc, got.failed], [1, ''], got.err)
    assert.deepEqual(got.suites, [])
    assert.match(got.err, /no test carries '@landing-docker-images '/)
  })

  test('a stale worker image skips only the boundary suite', async t => {
    const { gate } = newCase(t)
    const got = await gate([WARM_FILES[0]!, BOUNDARY_FILE], { image: 'stale' })
    assert.equal(got.rc, 0, got.err)
    assert.deepEqual(got.suites.toSorted(), WARM_RUNS)
  })

  test('with a fresh worker image the boundary suite runs after the isolation suites, and either failure blocks', async t => {
    const { gate } = newCase(t)
    const both = await gate([WARM_FILES[0]!, BOUNDARY_FILE], { image: 'fresh' })
    assert.equal(both.rc, 0, both.err)
    assert.deepEqual(both.suites.slice(0, 2).toSorted(), WARM_RUNS)
    assert.deepEqual(both.suites.slice(2), [FIDELITY_RUN])
    const warm = await gate([WARM_FILES[0]!, BOUNDARY_FILE], { image: 'fresh', warmRc: 1 })
    assert.equal(warm.rc, 1, warm.err)
    // The MySQL suite may be stopped before it starts; the boundary suite never does.
    assert.ok(warm.suites.includes(WARM_RUN), warm.err)
    assert.ok(!warm.suites.includes(FIDELITY_RUN), warm.err)
    const fidelity = await gate([WARM_FILES[0]!, BOUNDARY_FILE], { image: 'fresh', fidelityRc: 1 })
    assert.deepEqual([fidelity.rc, fidelity.failed], [1, FIDELITY_SUITE], fidelity.err)
  })

  for (const [file, boundary] of POOL_FILES) {
    test(`${file} runs the attorney wipe suite in a real container, and its exit is the verdict`, async t => {
      const { gate } = newCase(t)
      for (const poolRc of [0, 1, 75]) {
        const here = await gate([file], { image: 'fresh', poolRc })
        assert.equal(here.rc, poolRc, here.err)
        if (poolRc === 1) assert.equal(here.failed, POOL_SUITE)
        const then = boundary && poolRc === 0 ? [FIDELITY_RUN] : []
        assert.deepEqual(here.suites, [POOL_RUN, ...then])
        assert.ok(here.err.includes(`container pool reuse (${file})`), here.err)
      }
    })
  }

  for (const host of [
    { docker: 'down' },
    { docker: 'absent' },
    { image: 'missing' },
    { image: 'stale' },
  ] as const) {
    const on = Object.entries(host).flat().join(' ')
    for (const [file, boundary] of POOL_FILES) {
      test(`${on}: the wipe suite of ${file} runs on a pool node, never a skip`, async t => {
        const { repo, runner, gate } = newCase(t)
        const handed = ` ${runner} --lane landing --root ${repo} --images kovo-worker:tree --test ${POOL_SUITE}`
        for (const poolRc of [0, 1, 75]) {
          const got = await gate([file], { ...host, poolRc })
          assert.equal(got.rc, poolRc, got.err)
          assert.ok(got.suites[0]?.endsWith(handed), got.err)
          const andBoundary = boundary && poolRc === 0 && 'docker' in host
          assert.equal(got.suites.length, andBoundary ? 2 : 1, got.suites.join('\n'))
        }
      })
    }
    test(`${on} and no pool runner beside the script: no verdict on the wipe suite (75)`, async t => {
      const { runner, gate } = newCase(t)
      rmSync(runner)
      const alone = await gate([POOL_FILES[0][0]], host)
      assert.equal(alone.rc, 75, alone.err)
      assert.deepEqual(alone.suites, [])
    })
  }

  test('a merged tree without the wipe suite fails closed, wherever it would run', async t => {
    const { gate } = newCase(t)
    for (const docker of ['up', 'down', 'absent'] as const) {
      const got = await gate([POOL_FILES[0][0]], { docker, image: 'fresh' }, [POOL_SUITE])
      assert.equal(got.rc, 1, got.err)
      assert.deepEqual(got.suites, [])
      assert.match(got.err, /attorney-sandbox-wipe-docker\.test\.ts missing from the merged tree/)
    }
  })

  test('an unrelated diff starts no suite and asks no daemon', async t => {
    const { gate } = newCase(t)
    const got = await gate(['docs/notes.md', `docs/${WARM_FILES[0]}`, `docs/${POOL_FILES[0][0]}`])
    assert.equal(got.rc, 0, got.err)
    assert.deepEqual(got.calls, [])
  })

  test('a runtime file the boundary suite imports runs it alone; one it does not import runs none', async t => {
    const { gate } = newCase(t)
    const imported = await gate([BOUNDARY_FILE], { image: 'fresh' })
    assert.equal(imported.rc, 0, imported.err)
    assert.deepEqual(imported.suites, [FIDELITY_RUN])
    const other = await gate([`${LAB}/other.ts`], { image: 'fresh' })
    assert.deepEqual([other.rc, other.calls], [0, []], other.err)
  })

  test('every test file of the real tree that carries the tag is found, by the landing and by the plain-suite list', async t => {
    const { exec } = newCase(t)
    const root = resolve(import.meta.dirname, '..')
    const git = async (...args: string[]) => {
      const r = await exec('git', ['-C', root, ...args], process.env)
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.split('\n').filter(Boolean)
    }
    // Any ending: a suite in a kind of file that the lookups do not know is red here, not silently left out.
    const carriers = await git('grep', '-l', '^ [*] @landing-docker-images ', 'HEAD', '--', 'tests')
    const real = carriers
      .map(hit => hit.slice('HEAD:'.length))
      .filter(f => /\.test\.\w+$/.test(f))
      .toSorted()
    for (const ending of ['.test.ts', '.test.mjs'])
      assert.ok(
        real.some(f => f.endsWith(ending)),
        `a tagged ${ending} suite`,
      )
    const listed = [...dockerSuites(root, ['HEAD'])].filter(([, s]) => s.images.length > 0)
    assert.deepEqual(listed.map(([suite]) => suite).toSorted(), real)

    // The real lane over a diff that adds every file. Its hook, called once a suite is needed, swaps the run for a list.
    const [emptyTree = ''] = await git('hash-object', '-t', 'tree', '/dev/null')
    const script = `set -euo pipefail
eval "$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$MS")"
docker_lane_checkout() { run_docker_suites() { shift; printf '%s\\n' "$@"; exit 0; }; }
run_docker_fidelity "$ROOT" "$BASE" "$TIP" landing`
    const [tip = ''] = await git('rev-parse', 'HEAD')
    // As on a pool node: this checkout has the packages, so the pick runs here whatever this host's registry says.
    const here = { KOVO_POOL_REMOTE: '1' }
    const env = { PATH: tools, MS, ROOT: root, BASE: emptyTree, TIP: tip, ...here }
    const r = await exec(join(tools, 'bash'), ['-c', script], env)
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(r.stdout.trim().split('\n').toSorted(), real)
    const changed = /warm-fork docker resets \((.*)\)$/m.exec(r.stderr)?.[1]?.split(',') ?? []
    assert.deepEqual(
      real.filter(suite => !changed.includes(suite)),
      [],
      'a change to any of them runs them',
    )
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
    // Every tagged suite with cases that only a KVM host can run says so.
    const podmanSuites: string[] = []
    for (const suite of readdirSync(join(root, 'tests')).filter(f => /\.test\.\w+$/.test(f))) {
      const text = readFileSync(join(root, 'tests', suite), 'utf8')
      const [header = ''] = text.split('\n */\n', 1)
      if (!/^ \* @landing-docker-images /m.test(header)) continue
      if (header.includes('KOVO_REQUIRE_KVM_TESTS'))
        assert.match(header, /^ \* @landing-requires-kvm$/m, suite)
      // One that says it runs on the host's own rootless Podman, or spawns `podman` itself, needs a node that has it.
      const spawnsPodman = /\(\s*(?:\w+,\s*)?'podman',/.test(text)
      if (spawnsPodman || header.includes("host's own rootless Podman"))
        assert.match(header, /^ \* @landing-requires-podman$/m, suite)
      if (spawnsPodman) podmanSuites.push(suite)
    }
    assert.ok(podmanSuites.length > 0, 'the Podman route serves a real suite')
  })
})
