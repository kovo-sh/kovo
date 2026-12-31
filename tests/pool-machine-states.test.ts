/**
 * `~/.config/kovo/pool-machine-states.json`: every full worker learns which machines take jobs, from the real
 * `scripts/kovo-pool-sync.mjs`, and the real installer sets up the timer that keeps it fresh.
 *
 * Real processes over a loopback boundary: an `ssh` shim logs each command and runs it under a fake `$HOME` per host.
 * No network, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fakeBashTool } from './helpers/fake-tool.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const INSTALLER = join(REPO_ROOT, 'scripts', 'install-pool-drift-sync-timer.sh')
const FILE = join('.config', 'kovo', 'pool-machine-states.json')

const PLAIN = { name: 'plain', host: 'plain-ssh' }
const DRAINED = {
  name: 'drained',
  state: 'draining',
  agy: { account: 'acct-secret' },
  layout: { repo: '~/layout-secret/repo' },
  poolNodeName: 'identity-secret',
}
const DISABLED = { name: 'parked', disabled: true }
const MAC = { name: 'mac-a', host: 'mac-a-ssh', testsOnly: true, os: 'darwin' }
const DESKTOP = { name: 'desk', interactive: true }
const BROKER = { name: 'hub', brokerNode: true }
const NODES = [{ name: 'local' }, PLAIN, DRAINED, DISABLED, MAC, DESKTOP, BROKER]

const seen = (name: string, over: object = {}) => ({
  name,
  host: name,
  state: 'online',
  disabled: false,
  testsOnly: false,
  interactive: false,
  brokerNode: false,
  os: 'linux',
  ...over,
})
const EXPECTED = [
  // The registry loader itself reads `local`, the coordinator, as interactive.
  seen('local', { interactive: true }),
  seen('plain', { host: 'plain-ssh' }),
  seen('drained', { state: 'draining' }),
  seen('parked', { disabled: true }),
  seen('mac-a', { host: 'mac-a-ssh', testsOnly: true, os: 'darwin' }),
  seen('desk', { interactive: true }),
  seen('hub', { brokerNode: true }),
]

/** `dead` never answers, as ssh reports it. The log keeps the options too, one file per call. */
const SSH_SHIM = `ROOT='@ROOT@'; all="$*"
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift; host="$1"; shift
printf '%s\\t%s' "$host" "$all" >"$(mktemp "$ROOT/wire/XXXXXXXXXX")"
[[ "$host" == dead ]] && exit 255
[[ $# -eq 0 ]] && exit 0
mkdir -p "$ROOT/homes/$host"
exec env HOME="$ROOT/homes/$host" bash -c "$*"
`

function fixture(t: TestContext, nodes: object[] = NODES) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-machine-states-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const d of ['bin', 'wire', 'homes']) mkdirSync(join(root, d))
  fakeBashTool(join(root, 'bin', 'ssh'), SSH_SHIM.replaceAll('@ROOT@', root))
  // No checkout to sync from: `--states-only` must not need one.
  const env = hermeticHostEnv(root, {
    KOVO_SSH_BIN: join(root, 'bin', 'ssh'),
    KOVO_SCP_BIN: join(root, 'bin', 'no-scp'),
    KOVO_SYNC_REPO: join(root, 'no-checkout'),
  })
  const registry = join(env.KOVO_STATE_DIR ?? assert.fail('state dir'), 'compute-pool.json')
  const setNodes = (list: object[]) => writeFileSync(registry, JSON.stringify({ nodes: list }))
  setNodes(nodes)
  const exec = (...args: string[]) =>
    spawnSync(process.execPath, [POOL_SYNC, ...args], { env, encoding: 'utf8', timeout: 60_000 })
  const path = (host: string) => join(root, 'homes', host, FILE)
  return {
    root,
    env,
    setNodes,
    exec,
    path,
    sync: (...args: string[]) => {
      const r = exec('--json', ...args)
      assert.notEqual(r.stdout, '', r.stderr)
      const nodesByName = new Map<string, { status: string; error: string | null }>(
        JSON.parse(r.stdout).nodes.map((n: { node: string }) => [n.node, n]),
      )
      return { code: r.status, node: (name: string) => nodesByName.get(name) }
    },
    read: (host: string) => JSON.parse(readFileSync(path(host), 'utf8')),
    wire: () =>
      readdirSync(join(root, 'wire')).map(f => readFileSync(join(root, 'wire', f), 'utf8')),
  }
}

test('every full worker gets the state of every machine, and nothing else of the registry', t => {
  const f = fixture(t)
  const before = Date.now()
  const r = f.sync('--states-only')
  assert.equal(r.code, 0)
  assert.deepEqual(readdirSync(join(f.root, 'homes')).sort(), ['desk', 'drained', 'plain-ssh'])
  for (const host of ['desk', 'drained', 'plain-ssh']) {
    const { writtenAt, ...doc } = f.read(host)
    assert.deepEqual(doc, { schemaVersion: 1, nodes: EXPECTED })
    assert.equal(new Date(writtenAt).toISOString(), writtenAt)
    assert.ok(Date.parse(writtenAt) >= before && Date.parse(writtenAt) <= Date.now())
    assert.equal(statSync(f.path(host)).mode & 0o777, 0o600)
    assert.doesNotMatch(readFileSync(f.path(host), 'utf8'), /secret|layout|agy|account/)
    assert.deepEqual(readdirSync(join(f.root, 'homes', host, '.config', 'kovo')), [
      'pool-machine-states.json',
    ])
  }
  assert.equal(r.node(MAC.name)?.status, 'skipped')
})

test('--states-only runs no other step and leaves the shared ssh connection alone', t => {
  const f = fixture(t, [PLAIN, MAC])
  assert.equal(f.sync('--states-only').code, 0)
  const wire = f.wire()
  assert.equal(wire.length, 2, 'one probe and one write')
  for (const c of wire) {
    assert.match(c, /^plain-ssh\t.*ControlPath=none/)
    assert.match(c, /MACHINE_STATES=/)
    assert.doesNotMatch(c, /git |npm|docker|credential|compute-pool|-O exit/)
  }
  for (const flag of ['--with-creds', '--with-image']) {
    const refused = f.exec('--states-only', flag)
    assert.equal(refused.status, 2)
    assert.match(refused.stderr, /--states-only cannot be combined/)
  }
  assert.equal(f.wire().length, 2)
})

test('every sync renews writtenAt; --check writes nothing and reports only a changed machine list', t => {
  const f = fixture(t, [PLAIN, DRAINED])
  assert.equal(f.sync('--states-only', '--check').code, 1)
  assert.equal(existsSync(f.path('drained')), false)
  assert.equal(f.sync('--states-only').node('plain')?.status, 'synced')
  const first = readFileSync(f.path('plain-ssh'), 'utf8')

  const unchanged = f.sync('--states-only', '--check')
  assert.equal(unchanged.code, 0)
  assert.equal(unchanged.node('plain')?.status, 'converged')
  assert.equal(readFileSync(f.path('plain-ssh'), 'utf8'), first)

  assert.equal(f.sync('--states-only').node('plain')?.status, 'converged')
  const second = f.read('plain-ssh')
  assert.ok(second.writtenAt > JSON.parse(first).writtenAt)

  f.setNodes([{ ...PLAIN, state: 'draining' }, DRAINED])
  const drained = f.sync('--states-only', '--check')
  assert.equal(drained.code, 1)
  assert.equal(drained.node('plain')?.status, 'drifted')
  assert.deepEqual(f.read('plain-ssh'), second)
  assert.equal(f.sync('--states-only').code, 0)
  assert.equal(f.read('plain-ssh').nodes[0].state, 'draining')
})

test('an unreachable worker is reported, and the others still get the file', t => {
  const f = fixture(t, [{ name: 'dead' }, PLAIN])
  const r = f.sync('--states-only')
  assert.equal(r.code, 1)
  assert.equal(r.node('dead')?.status, 'error')
  assert.equal(r.node('dead')?.error, 'ssh_unreachable')
  assert.equal(r.node('plain')?.status, 'synced')
  assert.equal(f.read('plain-ssh').nodes.length, 2)
  assert.match(f.exec('--states-only').stdout, /^dead: error ssh_unreachable\nplain: converged$/m)
})

test('an ordinary sync ships the file too, beside the single-entry registry of the worker', t => {
  const f = fixture(t, [PLAIN, DRAINED, MAC])
  const repo = join(f.root, 'checkout')
  for (const args of [
    ['init', '-q', '-b', 'main', repo],
    ['-C', repo, 'commit', '-q', '--allow-empty', '-m', 'seed'],
  ])
    assert.equal(spawnSync('git', args, { env: f.env }).status, 0)
  f.env.KOVO_SYNC_REPO = repo
  f.sync('--nodes', 'plain')
  assert.deepEqual(
    f.read('plain-ssh').nodes.map((n: { name: string }) => n.name),
    ['plain', 'drained', 'mac-a'],
  )
  const own = join(f.root, 'homes', 'plain-ssh', '.config', 'kovo', 'compute-pool.json')
  assert.deepEqual(
    JSON.parse(readFileSync(own, 'utf8')).nodes.map((n: { name: string }) => n.name),
    ['plain'],
  )
})

/** The real installer on a checkout that holds this repo's pool sync; `systemctl` records its calls. */
function installer(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-states-timer-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  for (const d of [join(repo, 'scripts'), bin]) mkdirSync(d, { recursive: true })
  const calls = join(root, 'systemctl.calls')
  fakeBashTool(join(bin, 'systemctl'), `echo "$*" >>'${calls}'\n`)
  const env = hermeticHostEnv(root, { PATH: `${bin}:${process.env.PATH}` })
  assert.equal(spawnSync('git', ['init', '-q', repo], { env }).status, 0)
  const place = (name: string, text: string) => writeFileSync(join(repo, 'scripts', name), text)
  place('kovo-pool-sync.mjs', readFileSync(POOL_SYNC, 'utf8'))
  place('pool-drift-sync-cron.mts', '')
  const run = (...args: string[]) =>
    spawnSync('bash', [INSTALLER, '--repo', repo, ...args], { env, encoding: 'utf8' })
  const units = join(root, 'home', '.config', 'systemd', 'user')
  return { repo, calls, units, place, run }
}

test('the installer adds only the new timer with --states-only, and only the old one without', t => {
  const f = installer(t)
  const dry = f.run('--states-only', '--dry-run')
  assert.equal(dry.status, 0, dry.stderr)
  assert.match(dry.stdout, /^ExecStart=\S+ \S+\/scripts\/kovo-pool-sync\.mjs --states-only$/m)
  assert.match(dry.stdout, /^OnUnitActiveSec=2min$/m)
  assert.match(
    dry.stdout,
    /would run: systemctl --user enable --now kovo-pool-states-sync\.timer$/m,
  )
  assert.doesNotMatch(dry.stdout, /kovo-pool-drift|drift-sync-cron|credential/)
  assert.equal(existsSync(f.units), false)

  const old = f.run('--dry-run')
  assert.match(old.stdout, /^ExecStart=\S+ \S+\/scripts\/pool-drift-sync-cron\.mts$/m)
  assert.match(old.stdout, /^OnBootSec=5min\nOnUnitActiveSec=30min\nPersistent=true$/m)
  assert.doesNotMatch(old.stdout, /pool-states-sync|states-only/)

  const real = f.run('--states-only')
  assert.equal(real.status, 0, real.stderr)
  assert.deepEqual(readdirSync(f.units).sort(), [
    'kovo-pool-states-sync.service',
    'kovo-pool-states-sync.timer',
  ])
  assert.equal(
    readFileSync(f.calls, 'utf8'),
    '--user daemon-reload\n--user enable --now kovo-pool-states-sync.timer\n',
  )
})

test('the installer refuses a checkout whose pool sync does not know --states-only yet', t => {
  const f = installer(t)
  f.place('kovo-pool-sync.mjs', '// older\n')
  const r = f.run('--states-only')
  assert.equal(r.status, 1)
  assert.match(r.stderr, /missing .*kovo-pool-sync\.mjs --states-only/)
  assert.equal(existsSync(f.units), false)
})
