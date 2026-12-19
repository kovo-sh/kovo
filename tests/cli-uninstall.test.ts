/**
 * packages/cli/src/uninstall.mjs with injected fakes: no Docker, WSL or real home directory is touched.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const mod: any = await import(
  pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'uninstall.mjs')).href
)
const {
  uninstall,
  stripPathBlock,
  removePosixPathBlocks,
  defaultRemoveTree,
  stopBackgroundProcesses,
} = mod

const BLOCK = '# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\n# <<< kovo <<<\n'

function tempHome(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-uninstall-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const sub of ['runtime/node/bin', 'cli/src', 'bin', 'data'])
    mkdirSync(join(dir, '.kovo', sub), { recursive: true })
  writeFileSync(join(dir, '.kovo', 'docker-compose.yml'), 'services: {}\n')
  writeFileSync(join(dir, '.kovo', 'setup-state.json'), '{}\n')
  return dir
}

type Call = { name: string; arg?: unknown }

function fakeCtx(home: string, overrides: Record<string, unknown> = {}) {
  const calls: Call[] = []
  const ok = (detail: string) => ({ kind: 'done', detail })
  const ctx = {
    kovoHome: join(home, '.kovo'),
    userHome: home,
    platform: 'linux',
    stopBackground: async () => ({
      kind: 'skipped',
      reason: 'No Kovo background process was running.',
    }),
    stopStack: async (opts: unknown) => {
      calls.push({ name: 'stopStack', arg: opts })
      return ok('stopped')
    },
    stopLabs: async () => {
      calls.push({ name: 'stopLabs' })
      return ok('labs removed')
    },
    removeImages: async () => {
      calls.push({ name: 'removeImages' })
      return ok('images removed')
    },
    runtimeCleanup: [
      {
        name: 'rootless_dockerd',
        run: async (opts: unknown) => {
          calls.push({ name: 'hook:rootless_dockerd', arg: opts })
          return ok('stopped dockerd')
        },
      },
    ],
    removeWindowsUserPath: async (bin: string) => {
      calls.push({ name: 'removeWindowsUserPath', arg: bin })
      return ok('path')
    },
    removeTree: async (path: string) => {
      calls.push({ name: 'removeTree', arg: path })
      return defaultRemoveTree(path)
    },
    ...overrides,
  }
  return { ctx, calls }
}

test('uninstall removes runtime, cli, bin and the PATH block but keeps stack data', async t => {
  const home = tempHome(t)
  writeFileSync(join(home, '.bashrc'), `alias ll='ls -l'\n\n${BLOCK}`)
  const { ctx, calls } = fakeCtx(home)
  const result = await uninstall(ctx, { purge: false })

  assert.equal(result.kind, 'uninstalled')
  assert.equal(result.purged, false)
  assert.deepEqual(calls[0], { name: 'stopStack', arg: { volumes: false } })
  assert.ok(!calls.some(c => c.name === 'removeImages'), 'images are kept without --purge')
  assert.deepEqual(calls[1], { name: 'stopLabs' }, 'labs go down after the stack stops')
  assert.deepEqual(calls[2], { name: 'hook:rootless_dockerd', arg: { purge: false } })
  for (const dir of ['runtime', 'cli', 'bin']) assert.ok(!existsSync(join(home, '.kovo', dir)), dir)
  assert.ok(existsSync(join(home, '.kovo', 'data')))
  assert.ok(existsSync(join(home, '.kovo', 'docker-compose.yml')))
  assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), "alias ll='ls -l'\n")
})

test('uninstall --purge stops with volumes, removes images and deletes the whole Kovo home', async t => {
  const home = tempHome(t)
  const { ctx, calls } = fakeCtx(home)
  const result = await uninstall(ctx, { purge: true })

  assert.equal(result.kind, 'uninstalled')
  assert.equal(result.purged, true)
  assert.deepEqual(
    calls.slice(0, 4).map(c => c.name),
    ['stopStack', 'stopLabs', 'removeImages', 'hook:rootless_dockerd'],
  )
  assert.deepEqual(calls[0].arg, { volumes: true })
  assert.deepEqual(calls[3].arg, { purge: true })
  assert.ok(!existsSync(join(home, '.kovo')))
})

test('uninstall is blocked and removes nothing when the stack cannot be stopped', async t => {
  const home = tempHome(t)
  const { ctx, calls } = fakeCtx(home, {
    stopStack: async () => ({ kind: 'failed', detail: 'Cannot connect to the Docker daemon' }),
  })
  const result = await uninstall(ctx, { purge: false })

  assert.equal(result.kind, 'blocked')
  assert.match(result.reason, /Cannot connect to the Docker daemon/)
  assert.deepEqual(
    result.remediation.map((r: any) => r.command),
    ['kovo doctor', 'kovo uninstall'],
  )
  assert.deepEqual(calls, [])
  assert.ok(existsSync(join(home, '.kovo', 'runtime')))
  assert.ok(existsSync(join(home, '.kovo', 'cli')))
})

test('uninstall treats a missing stack as skipped and still removes the install', async t => {
  const home = tempHome(t)
  const { ctx } = fakeCtx(home, {
    stopStack: async () => ({ kind: 'skipped', reason: 'no stack' }),
  })
  const result = await uninstall(ctx, { purge: false })
  assert.equal(result.kind, 'uninstalled')
  assert.ok(!existsSync(join(home, '.kovo', 'cli')))
})

test('uninstall --purge reports partial with the failed steps and never suggests the kovo command it deleted', async t => {
  const home = tempHome(t)
  const { ctx } = fakeCtx(home, {
    runtimeCleanup: [
      {
        name: 'wsl_distro',
        run: async () => {
          throw new Error('wsl.exe exited 1')
        },
      },
    ],
  })
  const result = await uninstall(ctx, { purge: true })

  assert.equal(result.kind, 'partial')
  assert.deepEqual(result.failed, [
    { step: 'runtime_cleanup:wsl_distro', result: { kind: 'failed', detail: 'wsl.exe exited 1' } },
  ])
  assert.deepEqual(result.remediation, [], 'kovo is gone: no `kovo uninstall --purge` retry')
  assert.ok(!existsSync(join(home, '.kovo')), 'the remaining steps still ran')
})

test('uninstall removes labs after the stack stops and reports partial when a lab cannot be removed', async t => {
  const home = tempHome(t)
  const { ctx, calls } = fakeCtx(home, {
    stopLabs: async () => ({ kind: 'failed', detail: 'Could not remove the lab volumes' }),
  })
  const result = await uninstall(ctx, { purge: false })
  assert.equal(result.kind, 'partial')
  assert.deepEqual(result.failed, [
    { step: 'stop_labs', result: { kind: 'failed', detail: 'Could not remove the lab volumes' } },
  ])
  assert.equal(calls[0].name, 'stopStack')
  assert.ok(!existsSync(join(home, '.kovo', 'cli')), 'the remaining steps still ran')
  assert.deepEqual(
    result.remediation,
    [],
    'the kovo command was removed, so no kovo retry is suggested',
  )
})

test('uninstall on Windows clears the user PATH entry instead of shell rc files', async t => {
  const home = tempHome(t)
  writeFileSync(join(home, '.bashrc'), BLOCK)
  const { ctx, calls } = fakeCtx(home, { platform: 'win32' })
  const result = await uninstall(ctx, { purge: false })

  assert.equal(result.kind, 'uninstalled')
  assert.deepEqual(
    calls.find(c => c.name === 'removeWindowsUserPath')?.arg,
    join(home, '.kovo', 'bin'),
  )
  assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), BLOCK)
})

test('PATH block removal covers every installer rc file and deletes the installer-owned fish file', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-uninstall-rc-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  writeFileSync(join(home, '.zshrc'), `export A=1\n\n${BLOCK}export B=2\n`)
  writeFileSync(join(home, '.profile'), 'export C=3\n')
  mkdirSync(join(home, '.config', 'fish', 'conf.d'), { recursive: true })
  writeFileSync(
    join(home, '.config', 'fish', 'conf.d', 'kovo.fish'),
    '# >>> kovo >>>\nfish_add_path -g "$HOME/.kovo/bin"\n# <<< kovo <<<\n',
  )

  const res = removePosixPathBlocks(home)
  assert.equal(res.kind, 'done')
  assert.equal(readFileSync(join(home, '.zshrc'), 'utf8'), 'export A=1\nexport B=2\n')
  assert.equal(readFileSync(join(home, '.profile'), 'utf8'), 'export C=3\n')
  assert.ok(!existsSync(join(home, '.config', 'fish', 'conf.d', 'kovo.fish')))
  assert.equal(removePosixPathBlocks(home).kind, 'skipped', 'idempotent')
})

test('an unterminated Kovo marker is left untouched', () => {
  const text =
    'export A=1\n# >>> kovo >>>\nexport PATH="$HOME/.kovo/bin:$PATH"\nexport USER_LINE=1\n'
  assert.equal(stripPathBlock(text), text)
})

test('a block install.sh put at the top of ~/.bashrc (before the interactive guard) and in ~/.zprofile is removed', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-uninstall-top-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const guard = 'case $- in\n  *i*) ;;\n  *) return;;\nesac\nalias ll="ls -l"\n'
  writeFileSync(join(home, '.bashrc'), `${BLOCK}${guard}`)
  writeFileSync(join(home, '.zprofile'), `export Z=1\n\n${BLOCK}`)
  assert.equal(removePosixPathBlocks(home).kind, 'done')
  assert.equal(readFileSync(join(home, '.bashrc'), 'utf8'), guard)
  assert.equal(readFileSync(join(home, '.zprofile'), 'utf8'), 'export Z=1\n')
})

test('root-owned leftovers make the uninstall needs_root with the exact command, after everything else ran', async t => {
  const home = tempHome(t)
  const command = `sudo sh ${join(home, '.kovo-uninstall-root.sh')}`
  const { ctx } = fakeCtx(home, {
    runtimeCleanup: [
      {
        name: 'linux',
        run: async () => ({ kind: 'needs_root', detail: 'AppArmor profiles remain', command }),
      },
    ],
  })
  const result = await uninstall(ctx, { purge: true })
  assert.equal(result.kind, 'needs_root')
  assert.equal(result.purged, true)
  assert.deepEqual(result.remediation, [{ command, why: 'AppArmor profiles remain' }])
  assert.ok(!existsSync(join(home, '.kovo')), 'the purge itself still completed')
})

test('uninstall stops background processes before anything else', async t => {
  const home = tempHome(t)
  const order: string[] = []
  const { ctx, calls } = fakeCtx(home, {
    stopBackground: async () => {
      order.push(`stopBackground before ${calls.length} calls`)
      return { kind: 'done', detail: 'Stopped job lab-shop-0123abcd.' }
    },
  })
  const result = await uninstall(ctx, { purge: true })
  assert.deepEqual(order, ['stopBackground before 0 calls'])
  assert.deepEqual(result.steps[0], {
    step: 'stop_background',
    result: { kind: 'done', detail: 'Stopped job lab-shop-0123abcd.' },
  })
})

test('stopBackgroundProcesses kills the sign-in listener and live jobs through their run records', t => {
  const home = join(tempHome(t), '.kovo')
  const run = join(home, 'run')
  mkdirSync(run, { recursive: true })
  // Fake pids plus an injected process port: no real processes are spawned.
  const listener = { pid: 424_201 }
  const job = { pid: 424_202 }
  const live = new Set([listener.pid, job.pid])
  const signalled: number[] = []
  const port = {
    isAlive: (pid: number) => live.has(pid),
    kill: (pid: number) => {
      signalled.push(pid)
      live.delete(Math.abs(pid))
    },
  }
  const now = Date.now()
  writeFileSync(
    join(run, 'openrouter-signin.json'),
    JSON.stringify({
      kind: 'waiting',
      pid: listener.pid,
      sink: 'save',
      url: 'http://127.0.0.1:1/x',
      expiresAt: now + 60_000,
    }),
  )
  writeFileSync(
    join(run, 'lab-shop-0123abcd.json'),
    JSON.stringify({
      schema: 'kovo.job/v1',
      kind: 'running',
      pid: job.pid,
      task: { kind: 'lab_boot' },
      startedAt: now,
      progress: { label: 'building web', step: 2, total: 6 },
    }),
  )
  writeFileSync(join(run, 'setup.lock'), '{"pid":1}\n')
  const result = stopBackgroundProcesses(home, port)
  assert.deepEqual(result, {
    kind: 'done',
    detail: 'Stopped the OpenRouter sign-in listener, job lab-shop-0123abcd.',
  })
  // The listener directly; the job through its process group first.
  assert.deepEqual(signalled, [listener.pid, -job.pid])
  assert.ok(!existsSync(join(run, 'openrouter-signin.json')))
  assert.ok(!existsSync(join(run, 'lab-shop-0123abcd.json')))
  assert.ok(existsSync(join(run, 'setup.lock')), 'files that are not job records are left alone')
  assert.deepEqual(stopBackgroundProcesses(home, port), {
    kind: 'skipped',
    reason: 'No Kovo background process was running.',
  })
})

test('uninstall keeps the kovo retry while the kovo command itself could not be removed', async t => {
  const home = tempHome(t)
  const { ctx } = fakeCtx(home, {
    removeTree: async (path: string) => ({ kind: 'failed', detail: `Could not remove ${path}` }),
  })
  const result = await uninstall(ctx, { purge: false })
  assert.equal(result.kind, 'partial')
  assert.deepEqual(
    result.remediation.map((r: any) => r.command),
    ['kovo uninstall'],
  )
})
