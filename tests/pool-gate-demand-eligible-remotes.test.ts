/**
 * Gate demand (pool-gate-demand) is recorded only when the merge-gate pick has at least one remote node that is
 * online and admitted for the gate: a pool whose remotes are all offline / refused must not renew the
 * `gate_priority` pause on non-gate heavy work, since no gate can ever drain to them and the pause would never lift.
 * Real pool-scheduler processes against an ssh PATH shim (loopback, < 5s); temp ledger.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const leases = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href
)

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const GB = 1024 * 1024
/** Probe line `l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench` (headless). */
const probeLine = (load: number) =>
  `${load} ${load} 32 ${64 * GB} ${60 * GB} 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 0 0`

/** `box-a` answers `remote` ('busy' = saturated probe, 'offline' = ssh failure); local is saturated via load. */
function pickGate(remote: 'busy' | 'offline') {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-eligible-')))
  roots.push(dir)
  const ledger = join(dir, 'pool-leases.json')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  const answer = remote === 'busy' ? `echo "${probeLine(32)}"` : 'exit 255'
  writeFileSync(ssh, `#!/bin/sh\ncase "$6" in\n  box-a) ${answer} ;;\n  *) exit 255 ;;\nesac\n`)
  chmodSync(ssh, 0o755)
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'box-a', host: 'box-a' }]),
    KOVO_POOL_LEASES_OFF: '',
  })
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs'),
      ...['pick', '--job', 'merge-gate', '--node-name', 'box-a', '--json'],
      ...['--lease-pid', String(process.pid)],
    ],
    { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 10_000 },
  )
  const decision = JSON.parse(r.stdout.trim())
  return { decision, demand: leases.readLeaseSnapshot({ path: ledger }).gateDemand }
}

describe('pool gate demand counts only eligible remotes (real pool-scheduler process)', () => {
  it('a merge-gate wait over only offline remotes records no gate demand', () => {
    const { decision, demand } = pickGate('offline')
    assert.equal(decision.action, 'wait')
    assert.equal(demand, null, 'an offline remote cannot drain the gate: no pause is renewed')
  })

  it('a merge-gate wait over an online, admitted but saturated remote still records gate demand', () => {
    const { decision, demand } = pickGate('busy')
    assert.equal(decision.action, 'wait')
    assert.equal(demand?.label, 'merge-gate')
  })
})
