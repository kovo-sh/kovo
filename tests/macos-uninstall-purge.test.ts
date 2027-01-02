/**
 * macOS sandbox reinstall hygiene: `kovo uninstall --purge` deletes the Kovo Colima VM *with* its data disk
 * (`colima delete --data`), a reinstall that reuses an earlier Kovo VM says so in plain words (runtime step
 * `details.notice`), and the agent install guide matches the setup recovery commands and the real VM location.
 * Hermetic: a fake runtime ctx (no process, download or file write reaches the host).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test, { after } from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const PKG_DIR = join(ROOT, 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const macos = await load('src/runtime/macos.mjs')
const recovery = await load('src/setup-recovery.mjs')

// Only the lock of a VM start is a real file.
const HOME = mkdtempSync(join(tmpdir(), 'kovo-macos-purge-'))
after(() => rmSync(HOME, { recursive: true, force: true }))

type Call = { cmd: string; args: string[] }

function fakeCtx(existing: string[]) {
  const present = new Set(existing)
  const calls: Call[] = []
  const logs: string[] = []
  const ctx = {
    exec: async (cmd: string, args: string[]) => {
      calls.push({ cmd, args })
      if (cmd === 'docker' && args[0] === 'context')
        return { code: 1, stdout: '', stderr: 'no context' }
      if (cmd === 'sw_vers') return { code: 0, stdout: '14.5\n', stderr: '' }
      if (cmd === 'sysctl') return { code: 0, stdout: '1\n', stderr: '' }
      // Kovo's Chromium userns repair in its VM (`chromium-userns.mjs`): this VM kernel has no restriction.
      if (args[0] === 'ssh')
        return { code: 0, stdout: 'kovo-chromium-userns: unrestricted\n', stderr: '' }
      return { code: 0, stdout: 'ok\n', stderr: '' }
    },
    fetch: async () => {
      throw new Error('no downloads in this test')
    },
    fs: {
      mkdir: async () => {},
      writeFile: async () => {},
      rm: async () => {},
      chmod: async () => {},
      rename: async () => {},
      readFile: async (path: string) => {
        throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      },
      access: async (path: string) => {
        if (present.has(path)) return
        throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
      },
    },
    homedir: () => HOME,
    log: (line: string) => logs.push(line),
    env: { PATH: '/usr/bin:/bin' },
    interactive: false,
  }
  return { ctx, calls, logs, paths: macos.macPaths(ctx) }
}

const colimaCalls = (calls: Call[], colima: string) => calls.filter(c => c.cmd === colima)
const noAssets = macos.makeInstall({ arm64: [], x86_64: [] })

test('uninstall --purge deletes the Kovo Colima VM together with its data disk', async () => {
  const probe = fakeCtx([])
  const { ctx, calls, paths } = fakeCtx([probe.paths.colima])
  const result = await macos.cleanup(ctx, { purge: true })
  assert.equal(result.kind, 'removed')
  const [del] = colimaCalls(calls, paths.colima)
  assert.deepEqual(del?.args, ['delete', '--profile', macos.COLIMA_PROFILE, '-f', '--data'])
  assert.ok(result.removed.some((r: string) => r.includes('data disk')))
})

test('cleanup without purge keeps the Colima data disk (no --data)', async () => {
  const probe = fakeCtx([])
  const { ctx, calls, paths } = fakeCtx([probe.paths.colima])
  const result = await macos.cleanup(ctx, { purge: false })
  assert.equal(result.kind, 'removed')
  const [del] = colimaCalls(calls, paths.colima)
  assert.deepEqual(del?.args, ['delete', '--profile', macos.COLIMA_PROFILE, '-f'])
})

test('a failed purge delete keeps --purge in its retry command', async () => {
  const probe = fakeCtx([])
  const { ctx, paths } = fakeCtx([probe.paths.colima])
  const failing = {
    ...ctx,
    exec: async (cmd: string, args: string[]) =>
      cmd === paths.colima ? { code: 1, stdout: '', stderr: 'boom' } : ctx.exec(cmd, args),
  }
  const result = await macos.cleanup(failing, { purge: true })
  assert.equal(result.kind, 'blocked')
  assert.equal(result.remediation[0].command, 'kovo uninstall --purge')
})

test('reinstall onto a running Kovo VM reports the reuse in plain words', async () => {
  const probe = fakeCtx([])
  const { ctx } = fakeCtx([probe.paths.kovoSocket])
  const ready = await noAssets(ctx)
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.reuse.kind, 'reused')
  assert.match(ready.reuse.notice, /Reusing the Kovo sandbox VM from an earlier install/)
  assert.match(ready.reuse.notice, /kovo uninstall --purge/)
  const outcome = recovery.runtimeOutcome(ready)
  assert.equal(outcome.kind, 'done')
  assert.equal(outcome.details.notice, ready.reuse.notice)
})

test('reinstall that restarts a stopped Kovo VM profile reports the reuse', async () => {
  const probe = fakeCtx([])
  const { ctx, calls, logs, paths } = fakeCtx([probe.paths.colimaProfileDir])
  const ready = await noAssets(ctx)
  assert.equal(ready.kind, 'ready')
  assert.equal(ready.reuse.kind, 'reused')
  assert.ok(colimaCalls(calls, paths.colima).some(c => c.args[0] === 'start'))
  assert.ok(logs.some(l => l.includes(ready.reuse.notice)))
  assert.equal(recovery.runtimeOutcome(ready).details.notice, ready.reuse.notice)
})

test('a first install is fresh and carries no notice', async () => {
  const { ctx } = fakeCtx([])
  const ready = await noAssets(ctx)
  assert.equal(ready.kind, 'ready')
  assert.deepEqual(ready.reuse, { kind: 'fresh' })
  assert.deepEqual(recovery.runtimeOutcome(ready).details, { engine: ready.engine })
})

test('install guide documents the setup resume command and the real Colima VM location', () => {
  const guide = readFileSync(join(ROOT, 'docs', 'llms-install', 'guide.md'), 'utf8')
  assert.ok(guide.includes(`\`${recovery.RESUME}\``), `guide must explain ${recovery.RESUME}`)
  assert.ok(guide.includes('`~/.colima`'))
  assert.ok(!guide.includes('macOS installs Colima/Lima into `~/.kovo`'))
  assert.ok(guide.includes('data.runtimeNotice'))
})
