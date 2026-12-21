/**
 * `KOVO_LAB_SENSORS_FILE`: an external `--local-lab --origin` stack hands its ext-host state + relay socket dir to the
 * scan through a 0600 descriptor; the scan rehydrates the ext host, binds its listeners, and the run's
 * `extPlaneCapturesFor(runId)` answers `bound` with live host-attested captures (no `--seed-manifest`). A symlinked,
 * group/world-readable, missing, malformed or unknown-key descriptor fails closed; unset leaves the run untouched.
 *
 * Real process: the CLI cases spawn `scripts/cli.ts` end to end; the only stubs are a no-op `docker` PATH shim and an
 * `--import` preload replacing `Execution.start` (it prints the run's capture-plane kind, then settles `complete`).
 */
import assert from 'node:assert/strict'
import { request } from 'node:http'
import { connect } from 'node:net'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LAB_SENSORS_FILE_ENV,
  LabSensorsHandoffError,
  openLabSensorsHandoff,
  readLabSensorsDescriptor,
} from '../src/server/runtime/lab/lab-sensors-handoff.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-s3-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:43918'
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

let seq = 0
/** A persisted external ext host (state file) plus a short owner-only relay socket dir. */
async function externalStack(t: TestContext): Promise<{ statePath: string; socketDir: string }> {
  const name = `stack-${seq++}`
  mkdirSync(join(dir, name))
  const statePath = join(dir, name, 'ext-host-state.json')
  const socketDir = mkdtempSync('/tmp/ks3-')
  chmodSync(socketDir, 0o700)
  t.after(() => rmSync(socketDir, { recursive: true, force: true }))
  const host = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
    { statePath, socketDir, loopback: 'disabled', nowMs: () => Date.now() },
  )
  await host.persist()
  return { statePath, socketDir }
}

function writeDescriptor(body: unknown, mode = 0o600): string {
  const path = join(dir, `descriptor-${seq++}.json`)
  writeFileSync(path, typeof body === 'string' ? body : JSON.stringify(body), { mode })
  chmodSync(path, mode)
  return path
}

function refusal(code: string): (err: unknown) => boolean {
  return err => err instanceof LabSensorsHandoffError && err.code === code
}

function post(port: number, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, path, method: 'POST' }, res => {
      res.resume()
      res.on('end', () => resolve(res.statusCode ?? 0))
    })
    req.on('error', reject)
    req.end('{"event":"invoice.paid"}')
  })
}

/** One SMTP delivery, awaiting each reply before the next command. */
async function sendMail(port: number, to: string): Promise<void> {
  const socket = connect(port, '127.0.0.1')
  let buffered = ''
  const waiters: Array<() => void> = []
  socket.on('data', chunk => {
    buffered += chunk.toString()
    while (buffered.includes('\r\n') && waiters.length > 0) {
      buffered = buffered.slice(buffered.indexOf('\r\n') + 2)
      waiters.shift()?.()
    }
  })
  const reply = () => new Promise<void>(resolve => waiters.push(resolve))
  await reply()
  const body = `Subject: reset\r\n\r\nhttps://app.test/reset?t=abc\r\n.`
  for (const line of [
    'HELO app',
    'MAIL FROM:<app@app.test>',
    `RCPT TO:<${to}>`,
    'DATA',
    body,
    'QUIT',
  ]) {
    const answered = reply()
    socket.write(`${line}\r\n`)
    await answered
  }
  socket.destroy()
}

test('valid 0600 descriptor binds live SMTP / webhook / sensor capture planes for the run', async t => {
  const stack = await externalStack(t)
  const path = writeDescriptor({ origin: `${ORIGIN}/`, extHost: stack })
  const env: NodeJS.ProcessEnv = { [LAB_SENSORS_FILE_ENV]: path }
  const handoff = await openLabSensorsHandoff({
    origins: [ORIGIN],
    env,
    workBaseDir: dir,
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(env[LAB_SENSORS_FILE_ENV], undefined, 'the env entry is always consumed')
  assert.equal(handoff.kind, 'opened')
  if (handoff.kind !== 'opened') return
  const services = new LabRunExtServices()
  t.after(() => services.releaseAll())
  assert.deepEqual(services.planeCapturesFor('run-1'), {
    kind: 'unbound',
    reason: 'no_ext_services_bound',
  })
  await services.bind('run-1', handoff.binding, {
    containers: [],
    docker: async () => '',
  })
  const planes = services.planeCapturesFor('run-1')
  assert.equal(planes.kind, 'bound')
  if (planes.kind !== 'bound') return
  assert.ok(
    readdirSync(stack.socketDir).includes('http.sock'),
    'listeners bind in the stack relay dir',
  )
  const loopback = handoff.binding.endpoints.http.loopback
  assert.ok(loopback)
  await post(loopback.port, '/hooks/billing')
  assert.equal(
    planes.port.http.exchanges('/hooks/billing').length,
    1,
    'webhook captured live by the host',
  )
  const smtp = handoff.binding.endpoints.smtp.loopback
  assert.ok(smtp)
  await sendMail(smtp.port, 'victim@app.test')
  assert.equal(
    planes.port.smtp.list({ to: 'victim@app.test' }).length,
    1,
    'mail captured live by the host',
  )
  assert.equal(
    planes.port.sensors.envelope().records.length,
    2,
    'one host order across webhook + SMTP sensors',
  )
  await services.release('run-1')
  assert.deepEqual(
    readdirSync(dir).filter(n => n.startsWith('kovo-lab-sensors-')),
    [],
    'private state copy removed',
  )
})

test('unset KOVO_LAB_SENSORS_FILE leaves the run untouched', async () => {
  const handoff = await openLabSensorsHandoff({
    origins: [ORIGIN],
    env: {},
    workBaseDir: dir,
    signal: AbortSignal.timeout(5_000),
  })
  assert.deepEqual(handoff, { kind: 'unset' })
})

test('symlink, 0644, 0640, missing, malformed, unknown-key and foreign-origin descriptors fail closed', async t => {
  const stack = await externalStack(t)
  const body = { origin: ORIGIN, extHost: stack }
  assert.deepEqual(readLabSensorsDescriptor(writeDescriptor(body)), body)
  assert.throws(
    () => readLabSensorsDescriptor(writeDescriptor(body, 0o644)),
    refusal('mode_too_open'),
  )
  assert.throws(
    () => readLabSensorsDescriptor(writeDescriptor(body, 0o640)),
    refusal('mode_too_open'),
  )
  const link = join(dir, 'descriptor-link.json')
  symlinkSync(writeDescriptor(body), link)
  assert.throws(() => readLabSensorsDescriptor(link), refusal('symlink'))
  assert.throws(() => readLabSensorsDescriptor(join(dir, 'absent.json')), refusal('missing'))
  assert.throws(
    () => readLabSensorsDescriptor(writeDescriptor('{"origin":')),
    refusal('malformed_json'),
  )
  const dbTap = { ...body, dbTap: { journal: join(dir, 'db.jsonl') } }
  assert.throws(() => readLabSensorsDescriptor(writeDescriptor(dbTap)), refusal('invalid_schema'))
  const relative = { origin: ORIGIN, extHost: { ...stack, statePath: 'ext-host-state.json' } }
  assert.throws(
    () => readLabSensorsDescriptor(writeDescriptor(relative)),
    refusal('invalid_schema'),
  )
  await assert.rejects(
    openLabSensorsHandoff({
      origins: ['http://127.0.0.1:1'],
      env: { [LAB_SENSORS_FILE_ENV]: writeDescriptor(body) },
      workBaseDir: dir,
      signal: AbortSignal.timeout(5_000),
    }),
    refusal('origin_mismatch'),
  )
  assert.equal(readdirSync(stack.socketDir).length, 0, 'a refusal never binds a listener')
})

// ---- real-process CLI ------------------------------------------------------------------------------------------------

const binDir = join(dir, 'bin')
mkdirSync(binDir)
writeFileSync(join(binDir, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 })
const preload = join(dir, 'engine-preload.mjs')
const src = (path: string): string => JSON.stringify(pathToFileURL(join(REPO_ROOT, path)).href)
writeFileSync(
  preload,
  `
import { Execution } from ${src('src/server/execution.ts')}
import { getSharedLabRunner } from ${src('src/server/lab-runner.ts')}
Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  console.error('KOVO_TEST_PLANES ' + getSharedLabRunner().extPlaneCapturesFor(run.id).kind)
  this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
}
`,
)

function runScan(
  t: TestContext,
  descriptor: string | null,
): Promise<{ code: number | null; stderr: string }> {
  const out = join(dir, `out-${seq++}`)
  const args = [
    ...CLI_NODE_FLAGS,
    '--import',
    preload,
    'scripts/cli.ts',
    '--local-lab',
    '--origin',
    ORIGIN,
  ]
  args.push('--no-llm', '--timeout-sec', '5', '--output-dir', out)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    PATH: `${binDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
    KOVO_ALLOW_LOCAL_LAB: '1',
    NODE_TEST_CONTEXT: '',
  }
  delete env[LAB_SENSORS_FILE_ENV]
  if (descriptor) env[LAB_SENSORS_FILE_ENV] = descriptor
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    child.on('error', reject)
    child.on('close', code => resolve({ code, stderr }))
  })
}

test(
  'scan CLI --local-lab --origin: descriptor binds planes; 0644 fails closed; unset stays unbound',
  { timeout: 30_000 },
  async t => {
    const [bound, open] = await Promise.all([externalStack(t), externalStack(t)])
    const [ok, refused, unset] = await Promise.all([
      runScan(t, writeDescriptor({ origin: ORIGIN, extHost: bound })),
      runScan(t, writeDescriptor({ origin: ORIGIN, extHost: open }, 0o644)),
      runScan(t, null),
    ])
    assert.equal(ok.code, 0, ok.stderr)
    assert.match(ok.stderr, /KOVO_TEST_PLANES bound/)
    assert.deepEqual(readdirSync(bound.socketDir), [], 'listeners closed at the run boundary')
    assert.equal(refused.code, 1, refused.stderr)
    assert.match(refused.stderr, /LAB_SENSORS_HANDOFF_MODE_TOO_OPEN/)
    assert.doesNotMatch(refused.stderr, /KOVO_TEST_PLANES/)
    assert.equal(unset.code, 0, unset.stderr)
    assert.match(unset.stderr, /KOVO_TEST_PLANES unbound/)
    assert.ok(existsSync(bound.statePath), 'the external state file is never consumed')
  },
)
