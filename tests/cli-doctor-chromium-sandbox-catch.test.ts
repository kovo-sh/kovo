// `kovo doctor` never aborts when the Chromium sandbox probe throws: a CliError (or a spawn failure from the runner)
// becomes one required FAIL row with its detail and hint, and every other check still reports.
// Hermetic: fake docker runner and request; no Docker, network or real home dir.
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const pkg = join(import.meta.dirname, '..', 'packages', 'cli')
const load = (file: string) => import(pathToFileURL(join(pkg, 'src', file)).href)
const { runCli } = await load('cli.mjs')
const { materializeStack } = await load('stack.mjs')
const { CliError } = await load('util.mjs')

type DockerResult = { code: number; stdout: string; stderr: string }
type Check = { id: string; status: string; required: boolean; detail: string; hint?: string }

const isSandboxProbe = (args: string[]) => args.includes('exec') && args.includes('kovo')

function runner(onProbe: () => Promise<DockerResult>) {
  return async (_cmd: string, args: string[]): Promise<DockerResult> => {
    if (isSandboxProbe(args)) return onProbe()
    if (args[0] === 'info') return { code: 0, stdout: '27.3.1\n', stderr: '' }
    if (args[0] === 'compose' && args[1] === 'version')
      return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
    if (args[0] === 'version') {
      return {
        code: 0,
        stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
        stderr: '',
      }
    }
    return { code: 0, stdout: '', stderr: '' }
  }
}

async function runDoctorCli(t: TestContext, onProbe: () => Promise<DockerResult>) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-doctor-sandbox-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  materializeStack(home)
  let stdout = ''
  let stderr = ''
  const code = await runCli(['doctor', '--dir', home, '--json'], {
    env: { DOCKER_HOST: 'tcp://127.0.0.1:2375' },
    homedir: home,
    nodeVersion: '24.1.0',
    platform: 'linux',
    runner: runner(onProbe),
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    readTextFile: () => {
      throw Object.assign(new Error('fixture has no AppArmor sysctl'), { code: 'ENOENT' })
    },
    stdout: (line: string) => {
      stdout += line
    },
    stderr: (line: string) => {
      stderr += line
    },
  })
  return { code: code as number, stdout, stderr }
}

async function doctor(t: TestContext, onProbe: () => Promise<DockerResult>) {
  const { code, stdout } = await runDoctorCli(t, onProbe)
  const envelope = JSON.parse(stdout)
  assert.equal(code, envelope.exitCode)
  const checks: Check[] = envelope.data.checks
  return {
    code,
    ok: envelope.data.ok as boolean,
    checks,
    row: checks.find(c => c.id === 'apparmor-userns'),
  }
}

const OTHER_CHECKS = [
  'node',
  'docker',
  'docker-api',
  'compose',
  'buildx',
  'stack-files',
  'health',
  'isolation',
]

test('a CliError from the sandbox probe is one required FAIL row; the other checks still run', async t => {
  const { code, ok, checks, row } = await doctor(t, async () => {
    throw new CliError('Kovo engine socket is unreachable.', {
      hint: 'Run `kovo setup` to repair the engine.',
    })
  })
  assert.equal(ok, false)
  assert.equal(code, 1)
  assert.equal(row?.status, 'FAIL')
  assert.equal(row?.required, true)
  assert.match(row?.detail ?? '', /sandbox probe failed: Kovo engine socket is unreachable\./)
  assert.equal(row?.hint, 'Run `kovo setup` to repair the engine.')
  const ids = new Set(checks.map(c => c.id))
  for (const id of OTHER_CHECKS) assert.ok(ids.has(id), `doctor still reports ${id}`)
  assert.equal(checks.find(c => c.id === 'docker')?.status, 'PASS')
})

test('a spawn failure thrown by the runner is a FAIL row too, never an abort', async t => {
  const { row, checks } = await doctor(t, async () => {
    throw Object.assign(new Error('spawn docker ENOENT'), {
      code: 'ENOENT',
      syscall: 'spawn docker',
    })
  })
  assert.equal(row?.status, 'FAIL')
  assert.match(row?.detail ?? '', /spawn docker ENOENT/)
  assert.ok(row?.hint)
  assert.equal(checks.find(c => c.id === 'compose')?.status, 'PASS')
})

test('an unexpected programming error still propagates (not swallowed into a row)', async t => {
  const { code, stdout, stderr } = await runDoctorCli(t, async () => {
    throw new TypeError('bug in probe')
  })
  assert.notEqual(code, 0)
  assert.doesNotMatch(stdout, /apparmor-userns/)
  assert.match(stdout + stderr, /bug in probe/)
})

test('a passing sandbox probe stays a PASS row (clean twin)', async t => {
  const { row } = await doctor(t, async () => ({
    code: 0,
    stdout: 'kovo-sandbox-probe: ok\n',
    stderr: '',
  }))
  assert.equal(row?.status, 'PASS')
  assert.equal(row?.hint, undefined)
})
