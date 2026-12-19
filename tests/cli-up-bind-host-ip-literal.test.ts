/**
 * Proof (P1 candidate 34): `kovo up --bind` must only accept values Docker Compose can use as the
 * `host_ip` of the short-syntax port mapping `"${KOVO_BIND_HOST}:${KOVO_PORT}:8000"`. Compose rejects
 * non-literal IPs (`invalid IP address: localhost`, `invalid IP address: 300.1.1.1`), so a bind the CLI
 * accepts must either be rewritten to an IP literal before `docker compose up` or be refused with a
 * CliError before any side effect (state write, pin file, image pull). Hermetic: Docker is a mocked
 * runner whose `compose up` mirrors Compose's host_ip check; every filesystem effect lands in a temp dir.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { isIP } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const { runCli } = await load('src/cli.mjs')
const stack = await load('src/stack.mjs')

type RunnerCall = { args: string[]; env: Record<string, string> | undefined }

function tempHome(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-bind-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'stack')
}

/** Docker double: `compose up` fails exactly like Compose's port-spec parser for a non-IP host_ip. */
function composeLikeDocker() {
  const calls: RunnerCall[] = []
  const runner = async (_command: string, args: string[], options: any = {}) => {
    calls.push({ args, env: options.env })
    if (args[0] === 'version')
      return {
        code: 0,
        stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
        stderr: '',
      }
    if (args[0] === 'compose' && args[1] === 'version')
      return { code: 0, stdout: '2.30.0', stderr: '' }
    if (args[0] === 'compose' && args.includes('up')) {
      const hostIp = String(options.env?.KOVO_BIND_HOST ?? '127.0.0.1')
      if (isIP(hostIp) === 0)
        return { code: 1, stdout: '', stderr: `invalid IP address: ${hostIp}` }
    }
    return { code: 0, stdout: '', stderr: '' }
  }
  return { runner, calls }
}

async function up(home: string, extra: string[], runner: unknown) {
  let stderr = ''
  const code = await runCli(['up', '--dir', home, '--no-wait', '--pull', '--json', ...extra], {
    env: {},
    homedir: join(tmpdir(), 'kovo-cli-bind-nonexistent-home'),
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    sleep: async () => {},
    pollMs: 1,
    runner,
    stdout: () => {},
    stderr: (s: string) => {
      stderr += s
    },
  })
  return { code, stderr }
}

test('resolveStackConfig: every accepted bind reaches docker compose as an IP literal', t => {
  const home = tempHome(t)
  for (const bind of ['127.0.0.1', '::1', '0.0.0.0', 'localhost', '300.1.1.1']) {
    let config: any
    try {
      config = stack.resolveStackConfig({ env: {} }, home, { bind }, { forUp: true })
    } catch (error) {
      assert.equal((error as Error).name, 'CliError', `bind ${bind} rejected with a non-CliError`)
      continue
    }
    const hostIp = stack.composeEnv({ env: {} }, config, {
      path: '/var/run/docker.sock',
      source: 'default',
    }).KOVO_BIND_HOST
    assert.notEqual(
      isIP(hostIp),
      0,
      `bind "${bind}" accepted but KOVO_BIND_HOST="${hostIp}" is not an IP literal Compose can use`,
    )
  }
})

for (const bind of ['localhost', '300.1.1.1']) {
  test(`kovo up --bind ${bind}: no late compose failure after pulls, and no poisoned saved bind`, async t => {
    const home = tempHome(t)
    const first = composeLikeDocker()
    const r = await up(home, ['--bind', bind], first.runner)
    if (r.code !== 0) {
      // Refusal is fine only if it happens before any side effect.
      assert.ok(
        !first.calls.some(c => c.args[0] === 'pull'),
        `refused bind "${bind}" only after pulling images: ${r.stderr}`,
      )
      assert.ok(
        !first.calls.some(c => c.args[0] === 'compose' && c.args.includes('up')),
        `bind "${bind}" failed at compose up: ${r.stderr}`,
      )
      const statePath = join(home, stack.STATE_FILE)
      const saved = existsSync(statePath)
        ? JSON.parse(readFileSync(statePath, 'utf8')).bind
        : undefined
      assert.notEqual(saved, bind, `refused bind "${bind}" was persisted to ${stack.STATE_FILE}`)
    }
    // A later plain `kovo up` (no --bind) must not inherit an unusable bind from saved state.
    const again = composeLikeDocker()
    const r2 = await up(home, [], again.runner)
    assert.equal(r2.code, 0, `follow-up \`kovo up\` without --bind failed: ${r2.stderr}`)
  })
}

test('clean twin: IP-literal binds (127.0.0.1, ::1, 0.0.0.0) start the stack', async t => {
  for (const bind of ['127.0.0.1', '::1', '0.0.0.0']) {
    const home = tempHome(t)
    const docker = composeLikeDocker()
    const r = await up(home, ['--bind', bind], docker.runner)
    assert.equal(r.code, 0, `bind ${bind}: ${r.stderr}`)
    const upCall = docker.calls.find(c => c.args[0] === 'compose' && c.args.includes('up'))
    assert.equal(upCall?.env?.KOVO_BIND_HOST, bind)
  }
})

/**
 * Real-process guard: the shipped `kovo` binary against a PATH-shim `docker` that mirrors Compose's host_ip
 * check. A non-IP bind is refused before Docker is invoked at all; `localhost` reaches Compose as 127.0.0.1.
 */
const BIN = join(PKG_DIR, 'bin', 'kovo.mjs')
const DOCKER_SHIM = `#!${process.execPath}
const { appendFileSync } = require('node:fs')
const { isIP } = require('node:net')
const args = process.argv.slice(2)
appendFileSync(process.env.SHIM_LOG, JSON.stringify({ args, bind: process.env.KOVO_BIND_HOST }) + '\\n')
if (args[0] === 'version') process.stdout.write(JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }))
else if (args[0] === 'compose' && args[1] === 'version') process.stdout.write('2.30.0')
else if (args[0] === 'compose' && args.includes('up') && isIP(process.env.KOVO_BIND_HOST || '') === 0) {
  process.stderr.write('invalid IP address: ' + process.env.KOVO_BIND_HOST)
  process.exitCode = 1
}
`

test('real process: kovo up refuses a non-IP bind before any docker call', async t => {
  const { chmodSync, mkdirSync, writeFileSync } = await import('node:fs')
  const { spawnSync } = await import('node:child_process')
  const root = mkdtempSync(join(tmpdir(), 'kovo-cli-bind-proc-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const shimDir = join(root, 'bin')
  mkdirSync(shimDir)
  writeFileSync(join(shimDir, 'docker'), DOCKER_SHIM)
  chmodSync(join(shimDir, 'docker'), 0o755)
  const run = (home: string, bind: string) => {
    const log = join(root, `${bind}.log`)
    writeFileSync(log, '')
    const res = spawnSync(
      process.execPath,
      [BIN, 'up', '--dir', home, '--bind', bind, '--no-wait', '--pull', '--json'],
      {
        encoding: 'utf8',
        timeout: 10_000,
        env: { PATH: shimDir, HOME: root, SHIM_LOG: log },
      },
    )
    const calls = readFileSync(log, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(line => JSON.parse(line) as { args: string[]; bind?: string })
    return { res, calls }
  }

  const bad = run(join(root, 'bad'), '300.1.1.1')
  assert.equal(bad.res.status, 1, bad.res.stderr)
  assert.ok(/--bind must be an IP address/.test(bad.res.stderr), bad.res.stderr)
  assert.deepEqual(bad.calls, [], 'docker must not run for a refused bind')
  assert.equal(existsSync(join(root, 'bad', stack.STATE_FILE)), false)
})

// In-process: a real `kovo up` reads the host AppArmor userns sysctl in its Docker preflight (it is 1 on
// GitHub's Ubuntu 24.04 runners), so the accepted-bind path runs with the injected readTextFile instead.
test('kovo up --bind localhost reaches compose and saved state as 127.0.0.1', async t => {
  const home = tempHome(t)
  const docker = composeLikeDocker()
  const r = await up(home, ['--bind', 'localhost'], docker.runner)
  assert.equal(r.code, 0, r.stderr)
  const upCall = docker.calls.find(c => c.args[0] === 'compose' && c.args.includes('up'))
  assert.equal(upCall?.env?.KOVO_BIND_HOST, '127.0.0.1')
  assert.equal(JSON.parse(readFileSync(join(home, stack.STATE_FILE), 'utf8')).bind, '127.0.0.1')
})
