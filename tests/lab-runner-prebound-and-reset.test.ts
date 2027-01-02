/**
 * c57 pre-bound lab forwarder + `t=0` boot env (hermetic, fake Docker):
 * - the host loopback forwarder is listening BEFORE the primary target container's `docker run` args are built, so
 *   `$ref(origin:primary)` / `$ref(origin:<service>)` in container env resolve to that origin at `t=0`;
 * - a boot-env `$ref` that needs live apply state (minted secret, capture) fails closed before any container launch;
 * - a boot that fails after the pre-bind closes the forwarder (no leaked loopback listener).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createSeedLabPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { resolveLabBootEnv } from '../src/server/runtime/lab/lab-runner-boot.ts'
import { SeedApplyDriftError } from '../src/server/runtime/lab/seed-apply-drift.ts'
import { seedDriftOf } from './helpers/seed-results.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

function setup(t: { after(fn: () => void): void }) {
  const workspace = mkdtempSync(join(tmpdir(), 'kovo-lab-prebound-'))
  const scratch = join(workspace, 'tmp')
  const repoDir = join(workspace, 'repo')
  mkdirSync(scratch)
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), 'module.exports = {}\n')
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', TMPDIR: scratch })
  t.after(() => {
    env[Symbol.dispose]()
    rmSync(workspace, { recursive: true, force: true })
  })
  return { repoDir, stateDir: join(workspace, 'state') }
}

function labConfig(env: Record<string, string>) {
  return {
    enabled: true,
    image: 'node:24-bookworm-slim',
    startCommand: 'node /app/server.js',
    internalPort: 8080,
    healthPath: '/health',
    env,
  }
}

function envArg(args: readonly string[], key: string): string | undefined {
  for (let i = 0; i + 1 < args.length; i += 1) {
    const value = args[i + 1]
    if (args[i] === '-e' && value?.startsWith(`${key}=`)) return value.slice(key.length + 1)
  }
  return undefined
}

function tcpAccepts(port: number): Promise<boolean> {
  return new Promise(resolve => {
    const socket = connect({ host: '127.0.0.1', port })
    socket.once('connect', () => {
      socket.destroy()
      resolve(true)
    })
    socket.once('error', () => resolve(false))
  })
}

test('forwarder is bound before the primary launch and $ref(origin:primary) reaches boot env at t=0', async t => {
  const { repoDir, stateDir } = setup(t)
  let launchArgs: string[] | undefined
  let listeningAtLaunch = false
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (
      args[0] === 'run' &&
      launchArgs === undefined &&
      !args.includes('dev.kovo.role=net-sinkhole')
    ) {
      launchArgs = args
      const origin = new URL(envArg(args, 'APP_URL') ?? 'http://invalid:1')
      listeningAtLaunch = await tcpAccepts(Number(origin.port))
      throw new Error('fake stop after primary launch')
    }
    return ''
  }
  const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-prebound-origin',
      environment: 'local-lab',
      repoDir,
      labConfig: labConfig({
        APP_URL: '$ref(origin:primary)',
        CALLBACK: '$ref(origin:app)/auth/callback?x=$ref(origin:primary)',
        PLAIN: 'unchanged value',
      }),
    }),
    /fake stop after primary launch/,
  )
  assert.ok(launchArgs, 'primary container launch reached docker run')
  const appUrl = envArg(launchArgs, 'APP_URL')
  assert.match(appUrl ?? '', /^http:\/\/127\.0\.0\.1:\d+$/, 'origin resolved at t=0')
  assert.equal(envArg(launchArgs, 'CALLBACK'), `${appUrl}/auth/callback?x=${appUrl}`)
  assert.equal(envArg(launchArgs, 'PLAIN'), 'unchanged value')
  assert.equal(
    listeningAtLaunch,
    true,
    'forwarder accepted TCP before the target container launched',
  )
  assert.equal(
    await tcpAccepts(Number(new URL(appUrl ?? '').port)),
    false,
    'failed boot closed the forwarder',
  )
  assert.equal(runner.supervisor.isBooting('run-prebound-origin'), false)
})

test('a boot-env $ref needing live apply state fails closed before any container launch', async t => {
  const { repoDir, stateDir } = setup(t)
  let runs = 0
  const docker: DockerRunner = async args => {
    if (args.includes('{{json .Config.OnBuild}}')) return 'null\n' // ONBUILD veto: local base, no triggers
    if (args[0] === 'run' && !args.includes('dev.kovo.role=net-sinkhole')) runs += 1
    return ''
  }
  const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir })
  await assert.rejects(
    runner.startLabTarget({
      runId: 'run-prebound-mint-ref',
      environment: 'local-lab',
      repoDir,
      labConfig: labConfig({ ADMIN_PASSWORD: '$ref(mint:secret:admin)' }),
    }),
    (err: unknown) =>
      err instanceof SeedApplyDriftError &&
      err.drift.reason === 'REF_UNRESOLVED' &&
      /\$boot\.env\.ADMIN_PASSWORD/.test(err.message),
  )
  assert.equal(runs, 0, 'no container was launched with an unresolved slot')
})

test('the seed lab port returns an unresolvable boot env as a drift, and throws any other failure', async t => {
  const { repoDir, stateDir } = setup(t)
  const composeFile = join(repoDir, 'compose.yaml')
  writeFileSync(composeFile, 'services:\n  web:\n    image: node:24-bookworm-slim\n')
  const boot = async (secret: string, docker: DockerRunner) => {
    const runner = new LabRunner({ listSqliteFiles: noSqliteSearch, docker, stateDir })
    const lab = createSeedLabPort({
      runner,
      docker: { output: async () => '', status: async () => 1, listSqliteFiles: noSqliteSearch },
      env: {},
    })
    const pin = { baseTreeSha256: 'a'.repeat(64), composeSha256: 'b'.repeat(64) }
    const recipe = {
      ...{ version: 1, pin: { ...pin, registryBaseImageDigests: {} } },
      ...{ boot: { env: { ADMIN: secret } }, objects: [], steps: [] },
      personas: [
        {
          ...{ handle: 'alice', roleLabel: 'member', authKind: 'cookie' },
          ...{ tenantRef: null, privilege: null },
          whoami: {
            ...{ method: 'GET', path: '/me', expectStatus: 200 },
            principalIdCapture: { pointer: '/id', capture: 'alice.id' },
          },
        },
      ],
    }
    const unused = { socketPath: join(stateDir, 'unused.sock'), loopback: null }
    return lab.bootFresh({
      target: { repo: repoDir, composeFile, composeNetwork: null },
      recipe: { kind: 'recipe', recipeText: JSON.stringify(recipe), applyKey: 'k' },
      ext: { oidc: unused, smtp: unused, http: unused },
      discoveryTimeoutMs: 1_000,
      signal: AbortSignal.timeout(4_000),
    })
  }
  const idle: DockerRunner = async args =>
    args.includes('{{json .Config.OnBuild}}') ? 'null\n' : ''
  const drift = seedDriftOf(await boot('$ref(mint:secret:alice)', idle))
  assert.deepEqual([drift.reason, drift.path], ['REF_UNRESOLVED', '$boot.env.ADMIN'])
  const gone: DockerRunner = async () => {
    throw new Error('the engine is gone')
  }
  await assert.rejects(boot('$ref(mint:secret:alice)', gone), /the engine is gone/)
})

test('resolveLabBootEnv: byte-identical passthrough, unknown origin fails closed', () => {
  const origins = new Map([['primary', 'http://127.0.0.1:4100']])
  assert.deepEqual(resolveLabBootEnv({ A: 'x=$ref(origin:primary)', B: 'literal' }, origins), {
    A: 'x=http://127.0.0.1:4100',
    B: 'literal',
  })
  assert.throws(
    () => resolveLabBootEnv({ A: '$ref(origin:worker)' }, origins),
    /not resolvable at lab boot/,
  )
  assert.throws(
    () => resolveLabBootEnv({ A: '$ref(capture:obj.id)' }, origins),
    /not resolvable at lab boot/,
  )
})

test('resolveLabBootEnv: an env key named after an Object.prototype member stays an own entry', () => {
  const origins = new Map([['primary', 'http://127.0.0.1:4100']])
  const out = resolveLabBootEnv(
    { ['__proto__']: '$ref(origin:primary)', constructor: 'literal' },
    origins,
  )
  assert.deepEqual(Object.entries(out), [
    ['__proto__', 'http://127.0.0.1:4100'],
    ['constructor', 'literal'],
  ])
})
