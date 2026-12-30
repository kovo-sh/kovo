/**
 * `KOVO_LAB_SENSORS_FILE`: an external `--local-lab --origin` stack hands its ext-host state + relay socket dir to the
 * scan through a 0600 descriptor; the scan rehydrates the ext host, binds its listeners, and the run's
 * `extPlaneCapturesFor(runId)` answers `bound` with live host-attested captures (no `--seed-manifest`). A symlinked,
 * group/world-readable, missing, malformed or unknown-key descriptor fails closed; unset leaves the run untouched.
 *
 * The CLI cases drive the CLI's extracted hand-off (`openCliLabSensorsHandoff`) into a real `LabRunner` in-process;
 * the only fake is the Docker exec edge (`docker: async () => ''`).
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
import { openCliLabSensorsHandoff } from '../scripts/lib/cli-lab-sensors.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LAB_SENSORS_FILE_ENV,
  LabSensorsHandoffError,
  openLabSensorsHandoff,
  readLabSensorsDescriptor,
} from '../src/server/runtime/lab/lab-sensors-handoff.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-s3-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:43918'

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
  assert.equal(handoff.kind === 'opened' && handoff.extHost.kind, 'bound')
  if (handoff.kind !== 'opened' || handoff.extHost.kind !== 'bound') return
  const { binding } = handoff.extHost
  const services = new LabRunExtServices()
  t.after(() => services.releaseAll())
  assert.deepEqual(services.planeCapturesFor('run-1'), {
    kind: 'unbound',
    reason: 'no_ext_services_bound',
  })
  await services.bind('run-1', binding, {
    containers: [],
    docker: async () => '',
    fsSentinelRoots: [],
    attachDbWireJournal: () => () => undefined,
  })
  const planes = services.planeCapturesFor('run-1')
  assert.equal(planes.kind, 'bound')
  if (planes.kind !== 'bound') return
  assert.ok(
    readdirSync(stack.socketDir).includes('http.sock'),
    'listeners bind in the stack relay dir',
  )
  const loopback = binding.endpoints.http.loopback
  assert.ok(loopback)
  await post(loopback.port, '/hooks/billing')
  assert.equal(
    planes.port.http.exchanges('/hooks/billing').length,
    1,
    'webhook captured live by the host',
  )
  const smtp = binding.endpoints.smtp.loopback
  assert.ok(smtp)
  await sendMail(smtp.port, 'victim@app.test')
  assert.equal(
    planes.port.smtp.list({ to: 'victim@app.test' }).length,
    1,
    'mail captured live by the host',
  )
  const webhook = planes.port.sensors.envelopeFor('webhook_delivery').records
  const mail = planes.port.sensors.envelopeFor('smtp_delivery').records
  assert.deepEqual(
    [webhook.length, mail.length],
    [1, 1],
    'webhook + SMTP each in their own envelope',
  )
  const [hook] = webhook
  const [letter] = mail
  assert.ok(
    hook &&
      letter &&
      hook.orderEpochId === letter.orderEpochId &&
      hook.hostOrder < letter.hostOrder,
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

// ---- CLI hand-off wiring (`scripts/cli.ts` -> `openCliLabSensorsHandoff` -> `LabRunner`) --------------------------

/**
 * The CLI's run-boundary choreography in-process: open the hand-off, bind it to the run's real `LabRunner` (only the
 * Docker exec edge is faked), then the `finally` teardown (`sensorsHandoff.close()` + `labRunner.stopAll()`).
 */
async function scanHandoff(
  t: TestContext,
  input: { descriptor: string | null; attachOrigin: boolean },
): Promise<{ planes: string; runner: LabRunner }> {
  const env: NodeJS.ProcessEnv = input.descriptor
    ? { [LAB_SENSORS_FILE_ENV]: input.descriptor }
    : {}
  const handoff = await openCliLabSensorsHandoff({
    attachOrigin: input.attachOrigin,
    origins: [ORIGIN],
    env,
    workBaseDir: dir,
    signal: AbortSignal.timeout(5_000),
  })
  assert.equal(env[LAB_SENSORS_FILE_ENV], undefined, 'the env entry is always consumed')
  const runner = new LabRunner({
    listSqliteFiles: noSqliteSearch,
    docker: async () => '',
    stateDir: mkdtempSync(join(dir, 'lab-state-')),
  })
  t.after(() => runner.stopAll())
  const runId = `run-${seq++}`
  try {
    if (handoff.kind === 'opened' && handoff.extHost.kind === 'bound')
      await runner.bindExternalServices(
        runId,
        handoff.extHost.binding,
        labRunAttachScope(false, ORIGIN),
        new AbortController().signal,
      )
    return { planes: runner.extPlaneCapturesFor(runId).kind, runner }
  } finally {
    if (handoff.kind === 'opened') await handoff.close()
    await runner.stopAll()
  }
}

test('scan CLI --local-lab --origin: descriptor binds planes; 0644 fails closed; unset stays unbound', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const [bound, open] = await Promise.all([externalStack(t), externalStack(t)])

  const ok = await scanHandoff(t, {
    descriptor: writeDescriptor({ origin: ORIGIN, extHost: bound }),
    attachOrigin: true,
  })
  assert.equal(ok.planes, 'bound')
  assert.deepEqual(readdirSync(bound.socketDir), [], 'listeners closed at the run boundary')
  assert.ok(existsSync(bound.statePath), 'the external state file is never consumed')

  // The CLI's catch maps a refused hand-off to `Scan failed: ...` + exit 1 before the run starts.
  await assert.rejects(
    scanHandoff(t, {
      descriptor: writeDescriptor({ origin: ORIGIN, extHost: open }, 0o644),
      attachOrigin: true,
    }),
    /LAB_SENSORS_HANDOFF_MODE_TOO_OPEN/,
  )
  assert.deepEqual(readdirSync(open.socketDir), [], 'a refusal never binds a listener')

  assert.equal((await scanHandoff(t, { descriptor: null, attachOrigin: true })).planes, 'unbound')
})

test('scan CLI: a sensors descriptor without an attached --local-lab --origin stack fails closed', async t => {
  const stack = await externalStack(t)
  await assert.rejects(
    scanHandoff(t, {
      descriptor: writeDescriptor({ origin: ORIGIN, extHost: stack }),
      attachOrigin: false,
    }),
    new RegExp(`${LAB_SENSORS_FILE_ENV} needs --local-lab --origin <url>`),
  )
  assert.deepEqual(readdirSync(stack.socketDir), [], 'nothing binds')
  // Unset stays a no-op outside the attach lane too.
  assert.equal((await scanHandoff(t, { descriptor: null, attachOrigin: false })).planes, 'unbound')
})
