/**
 * standby-worker `--deallocate` needs the pool lease ledger to attest the drain: a missing ledger file reads as zero
 * leases in pool-leases, so the real CLI must fail closed (infra fault, exit 75) and never call `az vm deallocate`.
 * Real process: PATH `az` shim + temp compute-pool.json + a KOVO_POOL_LEASES_PATH that does not exist.
 */
import { it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'standby-worker.mts')
const STANDBY = { provider: 'azure', resourceGroup: 'kovo-standby-rg', vmName: 'kovo-standby-1' }

it('never deallocates a draining standby VM when the lease ledger file is missing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'standby-missing-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const azLog = join(dir, 'az.log')
  writeFileSync(join(bin, 'az'), `#!/bin/sh\necho "$*" >> "${azLog}"\nexit 0\n`)
  chmodSync(join(bin, 'az'), 0o755)
  const nodes = ['local', { name: 'azure-1', standby: STANDBY, state: 'draining' }]
  writeFileSync(join(dir, 'compute-pool.json'), JSON.stringify({ nodes }))
  const { KOVO_COMPUTE_POOL: _envRegistry, ...inherited } = process.env
  const env = {
    ...inherited,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    PATH: `${bin}:${process.env.PATH}`,
  }
  const r = spawnSync(process.execPath, [SCRIPT, '--deallocate', '--node', 'azure-1'], {
    env,
    encoding: 'utf8',
  })
  assert.equal(r.status, 75, r.stderr)
  assert.equal(JSON.parse(r.stdout).kind, 'fault')
  assert.equal(existsSync(azLog), false, 'az was never called')
  const state = JSON.parse(readFileSync(join(dir, 'compute-pool.json'), 'utf8')).nodes[1].state
  assert.equal(state, 'draining')
})
