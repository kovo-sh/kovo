/**
 * A job aimed at a `testsOnly` machine by name, over the real CLIs, registry loader and `resolveRemoteTarget`: refused
 * before any ssh call unless it is a test-only shard. Also what such a machine needs beside its shards: the sync, the
 * orphan reaper on macOS `ps` output, and drain / enable.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { resolveRemoteTarget, runKovoPathsCli } from '../scripts/lib/kovo-paths.mts'
import { ownNodeRegistry } from '../scripts/lib/pool-node-registry.mts'
import { reapLocalOrphans } from '../scripts/lib/pool-orphan-reaper.mts'
import { runRemoteJob } from '../scripts/lib/pool-remote-job.mts'
import { loadPoolConfig } from '../scripts/lib/pool-registry.mts'
import { writeNodeLifecycle } from '../scripts/lib/pool-registry-write.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const MAC = {
  name: 'mac-a',
  host: 'mac-a-ssh',
  poolNodeName: 'mac-a-id',
  testsOnly: true,
  os: 'darwin',
  layout: { repo: '~/mac/repo' },
}
const LINUX = { name: 'linux-a', host: 'linux-a-ssh', layout: { repo: '~/linux/repo' } }
const POOL = JSON.stringify({ nodes: [{ name: 'local', disabled: true }, LINUX, MAC] })
const MAC_IDS = [MAC.name, MAC.host, MAC.poolNodeName]
const REFUSED = /TESTS_ONLY_NODE_FORBIDDEN: node "mac-a" is testsOnly/

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tests-only-target-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function shim(dir: string, name: string, body: string): string {
  writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`)
  chmodSync(join(dir, name), 0o755)
  return join(dir, name)
}

/** One run of the real scheduler CLI over `POOL`; `ssh` records its calls and fails. */
async function run(t: TestContext, ...args: string[]) {
  const dir = scratch(t)
  const calls = join(dir, 'ssh-calls')
  const ssh = shim(dir, 'ssh', `echo "$*" >> '${calls}'\nexit 255`)
  const { NODE_TEST_CONTEXT: _c, KOVO_REMOTE_REPO_DIR: _r, ...base } = process.env
  const env: NodeJS.ProcessEnv = {
    ...base,
    HOME: dir,
    KOVO_STATE_DIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_COMPUTE_POOL: POOL,
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: ssh,
  }
  const r = await spawnAsync(t, process.execPath, ['scripts/pool-scheduler.mjs', ...args], {
    cwd: REPO,
    env,
    signal: t.signal,
  })
  const contacted = existsSync(calls) ? readFileSync(calls, 'utf8') : ''
  return { status: r.status, stderr: r.stderr, ssh: contacted }
}

const SHARD = ['--gate-role', 'pre-enqueue', '--gate-cmd', 'true']
const JOBS: Readonly<Record<string, readonly string[]>> = {
  'generic job': ['remote-exec', '--cmd', 'true'],
  'coding worker': ['remote-exec', '--cmd', 'true', '--job-kind', 'coding-worker'],
  'formatter run': ['remote-exec', '--cmd', 'true', '--job-kind', 'merge-train-check'],
  'merge gate': ['remote-gate', '--gate-cmd', 'true', '--gate-role', 'merge'],
  'checks of the pre-queue check': ['remote-gate', ...SHARD],
}

test('every job but a test-only shard is refused before any ssh; an ordinary node still takes it', async t => {
  await Promise.all(
    Object.entries(JOBS).flatMap(([what, [cmd = '', ...rest]]) => [
      run(t, cmd, '--host', MAC.host, ...rest).then(r => {
        assert.equal(r.status, 75, `${what}: ${r.stderr}`)
        assert.match(r.stderr, REFUSED, what)
        assert.equal(r.ssh, '', `${what}: no node was contacted`)
      }),
      run(t, cmd, '--host', LINUX.host, ...rest).then(r => {
        assert.doesNotMatch(r.stderr, /FORBIDDEN/)
        assert.match(r.ssh, /linux-a-ssh/, what)
      }),
    ]),
  )
})

test('name, ssh alias and pool node name are all refused, also beside another address or checkout', async () => {
  const env = { KOVO_COMPUTE_POOL: POOL }
  for (const id of MAC_IDS) {
    await assert.rejects(runRemoteJob({ host: id, cmd: 'true', env }), REFUSED)
    const placed = { host: '10.0.0.9', nodeName: id, remoteRepoDir: '~/x', cmd: 'true', env }
    await assert.rejects(runRemoteJob(placed), REFUSED)
  }
})

test('a test-only shard reaches the machine, in its own checkout; the flag is for that run alone', async t => {
  const r = await run(t, 'remote-gate', '--host', MAC.host, ...SHARD, '--test-only-shard')
  assert.doesNotMatch(r.stderr, /FORBIDDEN/)
  assert.match(r.ssh, /mac-a-ssh/)
  assert.match(r.ssh, /mac\/repo/)
  for (const args of [
    ['remote-gate', '--host', MAC.host, '--gate-role', 'merge', '--test-only-shard'],
    ['remote-exec', '--host', MAC.host, '--cmd', 'true', '--test-only-shard'],
  ]) {
    const misused = await run(t, ...args)
    assert.equal(misused.status, 2)
    assert.match(
      misused.stderr,
      /--test-only-shard applies to remote-gate --gate-role pre-enqueue only/,
    )
    assert.equal(misused.ssh, '')
  }
})

test('resolveRemoteTarget: refusal is the default, and other nodes resolve as before', () => {
  const env = { KOVO_COMPUTE_POOL: POOL }
  const at = (host: string, allowTestsOnly?: boolean) =>
    resolveRemoteTarget({
      host,
      nodeName: null,
      remoteRepoDir: null,
      env,
      loadPool: loadPoolConfig,
      ...(allowTestsOnly === undefined ? {} : { allowTestsOnly }),
    })
  for (const id of MAC_IDS) {
    assert.throws(() => at(id), REFUSED)
    assert.throws(() => at(id, false), REFUSED)
  }
  const { testsOnlyEntry, ...mac } = at(MAC.host, true)
  assert.equal(testsOnlyEntry?.name, MAC.name)
  assert.deepEqual(mac, {
    repoDir: MAC.layout.repo,
    nodeName: MAC.poolNodeName,
    layout: MAC.layout,
  })
  assert.equal(at(LINUX.host).testsOnlyEntry, null)
  assert.equal(at(LINUX.host).repoDir, LINUX.layout.repo)
  assert.equal(at('unregistered').nodeName, 'unregistered')
  const broker = { KOVO_COMPUTE_POOL: JSON.stringify([LINUX, { name: 'hub', brokerNode: true }]) }
  for (const allowTestsOnly of [true, false])
    assert.throws(
      () =>
        resolveRemoteTarget({
          host: 'hub',
          nodeName: null,
          remoteRepoDir: null,
          env: broker,
          loadPool: loadPoolConfig,
          allowTestsOnly,
        }),
      /BROKER_NODE_FORBIDDEN/,
    )
})

test('the pool sync takes the machine with its own layout, named or not, and ships it no registry', async () => {
  const { parseArgs, resolveNodes } = (await import('../scripts/kovo-pool-sync.mjs' as string)) as {
    parseArgs: (argv: string[]) => object
    resolveNodes: (
      opts: object,
      io: object,
    ) => { nodes: { name: string; host: string; repoDir: string; ownRegistry: object | null }[] }
  }
  const sync = (...argv: string[]) =>
    resolveNodes(parseArgs(argv), {
      env: { KOVO_COMPUTE_POOL: POOL, KOVO_STATE_DIR: '/nonexistent/tests-only-target' },
    }).nodes
  for (const nodes of [sync('--nodes', MAC.name), sync()]) {
    const mac = nodes.find(n => n.name === MAC.name)
    assert.deepEqual([mac?.host, mac?.repoDir], [MAC.host, MAC.layout.repo])
    assert.equal(mac?.ownRegistry, null)
  }
  assert.deepEqual(
    sync().map(n => n.name),
    [LINUX.name, MAC.name],
  )
  // pool-join.sh reads the same layout through the kovo-paths CLI.
  let out = ''
  const env = { KOVO_COMPUTE_POOL: POOL }
  assert.equal(
    runKovoPathsCli(['get', 'repo', '--node', MAC.name], { env, out: s => void (out += s) }),
    0,
  )
  assert.equal(out.trim(), MAC.layout.repo)
})

test('drain and enable write the state, and the machine reads its own registry', async t => {
  const dir = scratch(t)
  const path = join(dir, 'compute-pool.json')
  const env = { KOVO_STATE_DIR: dir }
  // Also when it is the only entry: nothing else has to be dispatchable.
  for (const nodes of [[LINUX, MAC], [MAC]]) {
    writeFileSync(path, JSON.stringify({ nodes }))
    const state = () =>
      loadPoolConfig({ env, includeTestsOnlyNodes: true }).find(n => n.name === MAC.name)?.state
    assert.equal(writeNodeLifecycle(MAC.name, 'draining', env), 'online')
    assert.equal(state(), 'draining')
    assert.equal(writeNodeLifecycle(MAC.name, 'online', env), 'draining')
    assert.equal(state(), 'online')
  }
  const own = ownNodeRegistry({ ...MAC, state: 'draining' }).text
  assert.deepEqual(JSON.parse(own).nodes[0].state, 'draining')
  const { nodeRole } = (await import('../scripts/lib/worker-memcap.mjs' as string)) as {
    nodeRole: (env: object) => string
  }
  const named = ownNodeRegistry({ name: 'mac-b', testsOnly: true }).text
  assert.equal(nodeRole({ KOVO_POOL_NODE: 'mac-b', KOVO_COMPUTE_POOL: named }), 'headless')
})

/** The real reaper script on a "Mac": `ps` answers like macOS (no `etimes`, one `-o` per column). */
async function reapOnMac(t: TestContext, rows: string, uname = 'Darwin') {
  const dir = scratch(t)
  const killed = join(dir, 'killed')
  shim(dir, 'uname', `echo ${uname}`)
  shim(dir, 'find', 'exit 0')
  shim(
    dir,
    'ps',
    `case "$*" in *etimes*|*=,*) echo 'ps: etimes: keyword not found' >&2; exit 1;; esac\n${rows}`,
  )
  const said: string[] = []
  // `kill` is a shell builtin: a function in front of the script records it.
  const kill = `kill() { echo "$*" >> '${killed}'; }\n`
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH}` }
  await reapLocalOrphans(
    'mac-a',
    script => spawnAsync(t, '/bin/sh', ['-c', kill + script], { cwd: dir, env, signal: t.signal }),
    line => said.push(line),
  )
  return { said, killed: existsSync(killed) ? readFileSync(killed, 'utf8').trim().split('\n') : [] }
}

const KF = 'node --test-reporter-destination=/private/tmp/kr-Ab12Cd/kf-1/r.tap'
const MAC_PS = `  501     1   501 S          29:59 ${KF}
  502     1   502 S          30:01 ${KF}
  503     1   503 S       01:00:01 ${KF}
  504     1   504 Ss   02-03:04:05 ${KF}
  505     1   505 S    02-03:04:05 /Users/u/.local/bin/claude --add-dir /private/tmp/kr-Ab12Cd/kf-1
  506     1   506 S    12-03:04:05 /sbin/launchd
  507   501   501 Z              - (node)`

test('the orphan reaper reads macOS ages', async t => {
  const r = await reapOnMac(t, `cat <<'EOF'\n${MAC_PS}\nEOF`)
  assert.deepEqual(r.killed, ['-TERM 502', '-KILL 503', '-KILL 504'])
  assert.deepEqual(r.said, ['[pool-scheduler] ORPHAN_KF_REAPED node=mac-a count=3'])
})

test('a process list the reaper cannot read is an error, never 0', async t => {
  for (const [rows, uname, reason] of [
    ['exit 1', 'Darwin', 'ps_failed'],
    ['exit 1', 'Linux', 'ps_failed'],
    [`cat <<'EOF'\n${MAC_PS.replace('30:01', 'soon')}\nEOF`, 'Darwin', 'ps_unreadable'],
    ['exit 0', 'Darwin', 'ps_unreadable'],
    ['exit 0', 'Plan9', 'unsupported_system_Plan9'],
  ] as const) {
    const r = await reapOnMac(t, rows, uname)
    assert.deepEqual(r.killed, [])
    assert.deepEqual(r.said, [`[pool-scheduler] ORPHAN_KF_REAP_FAILED node=mac-a reason=${reason}`])
  }
})
