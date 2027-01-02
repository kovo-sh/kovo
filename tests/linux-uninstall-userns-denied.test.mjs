// `kovo uninstall --purge` on a computer that denies rootlesskit a user namespace: rootlesskit then never runs the delete,
// so a retry could never finish. Files and the rootlesskit process are real; its denial and the system are fakes.
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import fsp from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(SRC, file)).href)
const { cleanup, linuxPaths } = await load('runtime/linux.mjs')
const { defaultRunner } = await load('util.mjs')

const DENIALS = [
  '[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: permission denied',
  '[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: operation not permitted',
  '[rootlesskit:parent] error: failed to start the child: fork/exec /proc/self/exe: no space left on device',
  '[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap 42 [0 1000 1] failed: exit status 1',
]
const DELETE_FAILED = '[rootlesskit:child ] error: command [rm -rf data] exited: exit status 1'

/** An installed engine with data whose rootlesskit always fails and says `stderr`. */
function installed(t, stderr) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-userns-denied-')))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linuxPaths(home, {})
  const layer = join(p.dataRoot, 'layers', 'one')
  mkdirSync(layer, { recursive: true })
  writeFileSync(join(layer, 'file'), 'x')
  mkdirSync(p.bin, { recursive: true })
  writeFileSync(p.rootlesskit, `#!/bin/sh\necho '${stderr}' >&2\nexit 1\n`, { mode: 0o755 })
  const inHome =
    call =>
    async (path, ...rest) => {
      if (String(path).startsWith(home)) return call(path, ...rest)
      throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
    }
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin:/bin' },
    interactive: false,
    log: () => {},
    notice: () => {},
    sleep: async () => {},
    fs: {
      ...fsp,
      readFile: inHome(fsp.readFile),
      access: inHome(fsp.access),
      readdir: inHome(fsp.readdir),
    },
    exec: async (cmd, args, options) =>
      cmd === p.rootlesskit
        ? defaultRunner(cmd, args, options)
        : { code: 1, stdout: '', stderr: '' },
  }
  return { ctx, p, layer }
}

test('without a user namespace the uninstall deletes the data itself and finishes', async t => {
  for (const denial of DENIALS) {
    const { ctx, p } = installed(t, denial)
    const result = await cleanup(ctx, { purge: true })
    assert.equal(result.kind, 'cleaned', `${denial}: ${JSON.stringify(result)}`)
    assert.ok(!existsSync(p.root))
  }
})

test('data only root can delete: the uninstall names the command, and finishes after it', async t => {
  if (process.getuid?.() === 0) return t.skip('root can delete everything')
  const { ctx, p, layer } = installed(t, DENIALS[0])
  chmodSync(layer, 0o555) // stands in for a layer that belongs to a subordinate uid
  const first = await cleanup(ctx, { purge: true })
  assert.equal(first.kind, 'blocked', JSON.stringify(first))
  assert.ok(first.reason.includes('rm -rf'), first.reason)
  assert.ok(first.reason.includes(p.removedData), first.reason)
  assert.ok(existsSync(p.rootlesskit), 'the programs stay for the retry')

  // What the named command does as root.
  const unlock = await defaultRunner('chmod', ['-R', 'u+w', p.removedData], {})
  assert.equal(unlock.code, 0, unlock.stderr)
  rmSync(p.removedData, { recursive: true })
  const second = await cleanup(ctx, { purge: true })
  assert.equal(second.kind, 'cleaned', JSON.stringify(second))
  assert.ok(!existsSync(p.root))
})

test('a delete that failed inside the user namespace still blocks', async t => {
  const { ctx, p } = installed(t, DELETE_FAILED)
  const result = await cleanup(ctx, { purge: true })
  assert.equal(result.kind, 'blocked', JSON.stringify(result))
  assert.ok(result.reason.includes(DELETE_FAILED), result.reason)
  assert.ok(existsSync(p.removedData))
  assert.ok(existsSync(p.rootlesskit))
})
