/**
 * `@kovo-sh/cli` Docker host preflights (Rung-1, hermetic): Docker Engine 26+ (API >= 1.45) gate for worker
 * `volume-subpath` scratch mounts, and the Ubuntu 23.10+/24.04 AppArmor userns gate for the Chromium sandbox.
 * Both are exercised through the real `kovo doctor` / `kovo up` entrypoints with a mocked docker runner and
 * an injected `readTextFile`, so no host Docker daemon or `/proc` state is consulted.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const stack = await load('src/stack.mjs')

const SYSCTL = stack.APPARMOR_USERNS_SYSCTL as string
const PROFILE = stack.APPARMOR_USERNS_PROFILE as string
const enoent = (path: string) =>
  Object.assign(new Error(`ENOENT: no such file or directory, open '${path}'`), { code: 'ENOENT' })

/** Injected file reader: `files` maps path -> content; anything else is ENOENT. */
const reader = (files: Record<string, string>) => (path: string) => {
  if (Object.hasOwn(files, path)) return files[path]
  throw enoent(path)
}

const versionJson = (apiVersion: string, engine = '25.0.5') =>
  JSON.stringify({
    Client: { ApiVersion: '1.47' },
    Server: { Version: engine, ApiVersion: apiVersion },
  })

function dockerRunner(apiVersion: string) {
  return async (_command: string, args: string[]) => {
    let sub = args
    if (args[0] === 'compose' && args[1] === '--project-name')
      sub = args.slice(args.lastIndexOf('-f') + 2)
    if (sub[0] === 'version') return { code: 0, stdout: versionJson(apiVersion), stderr: '' }
    if (sub[0] === 'info') return { code: 0, stdout: '27.3.1\n', stderr: '' }
    if (sub[0] === 'compose' && sub[1] === 'version')
      return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
    return { code: 1, stdout: '', stderr: 'not mocked' }
  }
}

async function cli(argv: string[], overrides: Record<string, unknown>) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    env: {},
    homedir: join(tmpdir(), 'kovo-preflight-test-nonexistent-home'),
    sleep: async () => {},
    pollMs: 1,
    platform: 'linux',
    request: async () => ({ status: 503, headers: {}, text: '' }),
    ...overrides,
    stdout: (s: string) => {
      stdout += s
    },
    stderr: (s: string) => {
      stderr += s
    },
  })
  return { code, stdout, stderr }
}

function tempHome(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-preflight-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'stack')
}

async function doctorRows(
  t: { after: (fn: () => void) => void },
  apiVersion: string,
  files: Record<string, string>,
) {
  const r = await cli(['doctor', '--dir', tempHome(t), '--json'], {
    runner: dockerRunner(apiVersion),
    readTextFile: reader(files),
  })
  const report = JSON.parse(r.stdout)
  const byId = Object.fromEntries(report.checks.map((c: { id: string }) => [c.id, c]))
  return { api: byId['docker-api'], userns: byId['apparmor-userns'] }
}

test('docker API gate: 1.44 FAILs with an Engine 26+ hint; 1.45 / 1.47 PASS', async t => {
  const old = await doctorRows(t, '1.44', {})
  assert.equal(old.api.status, 'FAIL')
  assert.equal(old.api.required, true)
  assert.match(old.api.detail, /API 1\.44, need >= 1\.45/)
  assert.match(old.api.hint, /Docker Engine 26\.0\+/)
  assert.match(old.api.hint, /volume-subpath/)
  for (const v of ['1.45', '1.47']) {
    const row = (await doctorRows(t, v, {})).api
    assert.equal(row.status, 'PASS', `${v}: ${JSON.stringify(row)}`)
    assert.equal(row.hint, undefined)
  }
  // Numeric (not lexical) comparison and fail-closed on missing server info.
  assert.equal(stack.evaluateDockerApiVersion({ code: 0, stdout: versionJson('1.100') }).ok, true)
  assert.equal(stack.evaluateDockerApiVersion({ code: 0, stdout: versionJson('1.9') }).ok, false)
  const noServer = stack.evaluateDockerApiVersion({
    code: 1,
    stdout: JSON.stringify({ Client: {}, Server: null }),
    stderr: 'Cannot connect to the Docker daemon',
  })
  assert.equal(noServer.ok, false)
  assert.match(noServer.detail, /Cannot connect/)
  assert.equal(stack.evaluateDockerApiVersion({ code: 0, stdout: 'not json' }).ok, false)
})

test('AppArmor userns gate: "1\\n" FAILs pointing at the one-time root script; "0\\n" or ENOENT PASS; scoped profile PASSes', async t => {
  const restricted = (await doctorRows(t, '1.47', { [SYSCTL]: '1\n' })).userns
  assert.equal(restricted.status, 'FAIL')
  assert.equal(restricted.required, true)
  assert.match(restricted.detail, /apparmor_restrict_unprivileged_userns=1/)
  assert.match(restricted.hint, /kovo setup --json/)
  assert.match(restricted.hint, /enable-sandbox\.sh/)
  assert.match(restricted.hint, /kovo-chromium-userns/)
  assert.doesNotMatch(
    restricted.hint,
    /sysctl -w|docs\/DOCKER\.md/,
    'no global sysctl change, no uninstalled doc',
  )

  assert.equal((await doctorRows(t, '1.47', { [SYSCTL]: '0\n' })).userns.status, 'PASS')
  assert.equal((await doctorRows(t, '1.47', {})).userns.status, 'PASS')
  // docs/DOCKER.md fix 1 keeps the restriction on but grants `userns` to Chromium via a scoped profile.
  const scoped = (
    await doctorRows(t, '1.47', { [SYSCTL]: '1\n', [PROFILE]: 'profile kovo-chromium-userns {}' })
  ).userns
  assert.equal(scoped.status, 'PASS')
  // Non-Linux hosts (Docker Desktop VM) are not subject to the host sysctl.
  assert.equal(
    stack.checkAppArmorUserns({ platform: 'darwin', readTextFile: reader({ [SYSCTL]: '1\n' }) }).ok,
    true,
  )
  // Unreadable sysctl fails closed instead of silently passing.
  const eacces = stack.checkAppArmorUserns({
    platform: 'linux',
    readTextFile: () => {
      throw Object.assign(new Error('EACCES'), { code: 'EACCES' })
    },
  })
  assert.equal(eacces.ok, false)
})

test('kovo up refuses to start the stack on an old engine or a restricted AppArmor host', async t => {
  const calls: string[][] = []
  const runner = async (command: string, args: string[]) => {
    calls.push(args)
    return dockerRunner('1.44')(command, args)
  }
  const old = await cli(['up', '--dir', tempHome(t), '--no-wait'], {
    runner,
    readTextFile: reader({}),
  })
  assert.equal(old.code, 1)
  assert.match(old.stderr, /Docker preflight failed: Engine 25\.0\.5 \(API 1\.44/)
  assert.match(old.stderr, /Docker Engine 26\.0\+/)
  assert.ok(
    !calls.some(a => a.includes('up') || a[0] === 'pull'),
    'no pull / compose up after a failed preflight',
  )

  const userns = await cli(['up', '--dir', tempHome(t), '--no-wait'], {
    runner: dockerRunner('1.47'),
    readTextFile: reader({ [SYSCTL]: '1\n' }),
  })
  assert.equal(userns.code, 1)
  assert.match(userns.stderr, /apparmor_restrict_unprivileged_userns=1/)
  assert.match(userns.stderr, /hint: Run `kovo setup --json`/)
})
