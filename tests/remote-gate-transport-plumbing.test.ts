/**
 * Remote gate transport plumbing:
 *   - `gateCmdTypechecks`: a `--shard k/K --shard-role tests` shard never ships tsc seeds (its 0/K check shard owns tsc);
 *   - the shared per-host ssh ControlMaster (gate-ssh-mux.mts): one 0700 `$HOME/.cache/kovo/ssh-mux` socket dir,
 *     `ControlPersist=120s`, a symlinked / foreign dir disables the mux (plain ssh) instead of weakening it;
 *   - real process: `sshExec` (the pool probe path) and `deliverGateBatch` (the sharded gate's side ssh) both reach a
 *     PATH-shim `ssh` (KOVO_SSH_BIN) carrying the shared ControlPath.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { gateCmdTypechecks } from '../scripts/lib/gate-shard-balance.mts'
import { sharedSshMux, sshMuxOpts, wrapSshMux } from '../scripts/lib/gate-ssh-mux.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const scratch = (t: { after(fn: () => void): void }): string => {
  const dir = mkdtempSync(join(tmpdir(), 'gate-transport-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('gateCmdTypechecks: --shard-role tests shards ship no tsc seeds', () => {
  const gate = 'bash scripts/worker-gate.sh'
  assert.equal(gateCmdTypechecks(`${gate} --shard 1/3 --shard-role tests`), false)
  assert.equal(gateCmdTypechecks(`${gate} --shard 2/3 --shard-role tests --base main`), false)
  assert.equal(gateCmdTypechecks(`${gate} --shard 0/3`), true, 'the check lane typechecks')
  assert.equal(gateCmdTypechecks(`${gate} --shard 1/3`), true, 'the shared layout lead typechecks')
  assert.equal(gateCmdTypechecks(`${gate} --shard 2/3`), false)
  assert.equal(gateCmdTypechecks(gate), true, 'unsharded')
  assert.equal(
    gateCmdTypechecks(`${gate} --shard-role testsuite --shard 1/3`),
    true,
    'role must be exactly tests',
  )
})

test('sharedSshMux: a private 0700 socket dir under $HOME, tightened, never a symlink', t => {
  const home = scratch(t)
  const mux = sharedSshMux({ HOME: home })
  const dir = join(home, '.cache', 'kovo', 'ssh-mux')
  assert.equal(mux.kind, 'shared')
  assert.equal(statSync(dir).mode & 0o777, 0o700)
  const opts = sshMuxOpts(mux)
  assert.ok(opts.includes('ControlMaster=auto'))
  assert.ok(opts.includes(`ControlPath=${join(dir, '%r@%h:%p')}`))
  assert.ok(opts.includes('ControlPersist=120s'))

  chmodSync(dir, 0o755)
  assert.equal(sharedSshMux({ HOME: home }).kind, 'shared')
  assert.equal(statSync(dir).mode & 0o777, 0o700, 'a loosened dir is tightened back to 0700')

  const evil = scratch(t)
  const target = join(evil, 'elsewhere')
  mkdirSync(target)
  mkdirSync(join(evil, '.cache', 'kovo'), { recursive: true })
  symlinkSync(target, join(evil, '.cache', 'kovo', 'ssh-mux'))
  const refused = sharedSshMux({ HOME: evil })
  assert.equal(refused.kind, 'unavailable')
  assert.deepEqual(sshMuxOpts(refused), [], 'no mux: plain ssh, never a socket in a redirected dir')
})

test('wrapSshMux: prepends the mux opts to ssh / scp only', t => {
  const mux = sharedSshMux({ HOME: scratch(t) })
  const seen: [string, string[]][] = []
  const run = wrapSshMux(mux, { sshBin: 'ssh', scpBin: 'scp' }, (cmd: string, args: string[]) => {
    seen.push([cmd, args])
    return 0
  })
  run('ssh', ['--', 'node-a', 'true'], {})
  run('scp', ['-q', 'a', 'node-a:b'], {})
  run('git', ['status'], {})
  assert.deepEqual(seen[0]![1].slice(0, sshMuxOpts(mux).length), [...sshMuxOpts(mux)])
  assert.deepEqual(seen[1]![1].slice(0, sshMuxOpts(mux).length), [...sshMuxOpts(mux)])
  assert.deepEqual(seen[2]![1], ['status'])
})

test('real process: sshExec probes and deliverGateBatch ride the shared ControlPath', t => {
  const dir = scratch(t)
  const home = join(dir, 'home')
  mkdirSync(home)
  const log = join(dir, 'ssh.log')
  const shim = join(dir, 'ssh')
  // The PATH-shim boundary: one JSON argv line per call, stdin appended, then a probe-shaped reply.
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const fs = require('node:fs')
let input = ''
try { input = fs.readFileSync(0, 'utf8') } catch {}
fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify({ argv: process.argv.slice(2), input }) + '\\n')
process.stdout.write('ok\\n')
`,
  )
  chmodSync(shim, 0o755)
  const scheduler = pathToFileURL(join(ROOT, 'scripts/pool-scheduler.mjs')).href
  const dispatch = pathToFileURL(join(ROOT, 'scripts/lib/gate-batch-dispatch.mts')).href
  const script = `
    const { sshExec } = await import(${JSON.stringify(scheduler)})
    const { deliverGateBatch } = await import(${JSON.stringify(dispatch)})
    const probe = await sshExec('node-a', 'true', { sshTimeoutMs: 3000 })
    const shard = { token: 't1', logPath: '/dev/null', host: 'node-a' }
    const delivered = await deliverGateBatch(shard, '/w/.kovo/gate-batches/t1', 1, ['tests/a.test.ts'])
    console.log(JSON.stringify({ probe: probe.code, delivered }))
  `
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
    cwd: ROOT,
    env: { ...process.env, HOME: home, KOVO_SSH_BIN: shim, KOVO_POOL_LEASES_OFF: '1' },
    encoding: 'utf8',
  })
  assert.deepEqual(JSON.parse(out.trim().split('\n').pop()!), { probe: 0, delivered: true })
  const calls = readFileSync(log, 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as { argv: string[]; input: string })
  assert.equal(calls.length, 2)
  const path = `ControlPath=${join(home, '.cache', 'kovo', 'ssh-mux', '%r@%h:%p')}`
  for (const c of calls) {
    assert.ok(c.argv.includes(path), `muxed: ${c.argv.join(' ')}`)
    assert.ok(c.argv.includes('ControlPersist=120s'))
    assert.equal(c.argv[c.argv.indexOf('--') + 1], 'node-a')
  }
  assert.equal(calls[1]!.input, 'tests/a.test.ts\n', 'the batch body rides ssh stdin')
  assert.equal(statSync(join(home, '.cache', 'kovo', 'ssh-mux')).mode & 0o777, 0o700)
})
