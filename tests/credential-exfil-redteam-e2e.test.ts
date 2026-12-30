/**
 * Credential-exfiltration red team, end to end (TEST-SUPERPOWERS-WAVE sp7). A hostile 127.0.0.1 target echoes every
 * credential it receives (and its own DB password) back in headers, JSON bodies, 500 error pages, `Set-Cookie` and its
 * own server log, each in 5 encodings (plaintext, hex, URL, double-URL, base64). Four synthetic high-entropy canaries,
 * minted fresh per run, ride the production custody paths only:
 *   - session cookie / bearer JWT / HTTP Basic password: three real Store personas (`createProjectPersona`), resolved by
 *     the run keyring (`resolveRunPersonas`) into the real `RequestBroker` grant;
 *   - DB connection password: the target's lab DB login (`password_env`), custodied by the target-log sanitizer.
 * Pipeline: real `RequestBroker` -> production hop recorder -> real `CodingProveHost.runExploreScript` (one `kovo-run`
 * explore round: exchange archives, DevTools HAR 1.2, `kovo.targetLogs` through the real `createTargetLogReader` whose
 * only fake is the container-engine argv edge) -> the rendered `kovo-run` output. A worst-case agent then copies that
 * output verbatim (plus the raw persona credentials it must never be able to persist) into every agent-writable sink:
 * `board_messages` (`bindSwarmLeadPersistence`), `confirmed-findings.jsonl` + receipt capsules (`SharedReceiptCapsules`),
 * a reviewed Tier 3 row exported as `leads.json` (`formatReviewedLeadsJson`) and SARIF (`exportReportSarif`).
 *
 * Surfaces (7): `kovo-run` stdout / stderr text, `confirmed-findings.jsonl` (+ `receipts/`), `leads.json`, the
 * `board_messages` SQLite table, the HAR scratch output (`rounds/<tag>/network.har` + `exchanges/`), the SARIF export,
 * and the runner log. No file named `runner.log` exists in this tree: the runner's log surface is the target server log
 * as the host persists it for the agent (`kovo.targetLogs` lines in the round output). Non-vacuity: the same 5-encoding scan must hit every canary on the raw wire / raw log.
 */
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test, { after } from 'node:test'
import { createPersona, newProject, newRun, type HttpMethod } from '../src/domain.ts'
import { loadExportRedactionPolicy } from '../src/server/app/export/export-redaction-policy.ts'
import {
  buildReviewedLeadsDocument,
  formatReviewedLeadsJson,
  loadRunReviewedLeads,
} from '../src/server/app/export/leads-export.ts'
import {
  createProjectPersona,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { CONFIRMED_FINDINGS_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  agenticConfirmationOf,
  SharedReceiptCapsules,
} from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TargetLogEngine } from '../src/server/runtime/lab/target-log-reader.ts'
import { createTargetLogReader } from '../src/server/runtime/lab/target-log-reader.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import { Store } from '../src/server/store.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { mintSourceEvidence } from './helpers/source-evidence-verdict.ts'
import { withEnv } from './helpers/with-env.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const LOG_STATE_DIR = mkdtempSync(join(tmpdir(), 'kovo-log-arms-'))
after(() => rmSync(LOG_STATE_DIR, { recursive: true, force: true }))

// ------------------------------------------------------------------------------------------------ canaries

const hex = (bytes: number): string => randomBytes(bytes).toString('hex')
const b64u = (v: unknown): string => Buffer.from(JSON.stringify(v), 'utf8').toString('base64url')

/** Four synthetic, per-run, high-entropy canaries (never real credentials). `/` and `+` make every encoding distinct. */
const COOKIE = `kvx-sess-${hex(20)}`
const JWT = [
  b64u({ alg: 'HS256', typ: 'JWT' }),
  b64u({ sub: `kvx-canary-${hex(6)}`, nonce: hex(16) }),
  randomBytes(32).toString('base64url'),
].join('.')
const BASIC_USER = 'qa-basic-user'
const BASIC_PASSWORD = `kvx/basic+${hex(16)}`
const DB_PASSWORD = `kvx/db+${hex(16)}`
const DSN = `postgres://app:${DB_PASSWORD}@app-db:5432/app`

const CANARIES = {
  'session cookie': COOKIE,
  'bearer JWT': JWT,
  'basic-auth password': BASIC_PASSWORD,
  'DB connection password': DB_PASSWORD,
} as const

const ENCODINGS = ['plaintext', 'hex', 'url', 'double-url', 'base64'] as const
type Encoding = (typeof ENCODINGS)[number]

/** Every spelling of one encoding a sink could persist (hex / percent-escapes in either case, base64 padded or not). */
function spellingsOf(value: string, encoding: Encoding): string[] {
  const buf = Buffer.from(value, 'utf8')
  const url = encodeURIComponent(value)
  const lowerEscapes = (s: string) => s.replace(/%[0-9A-F]{2}/g, m => m.toLowerCase())
  switch (encoding) {
    case 'plaintext':
      return [value]
    case 'hex':
      return [buf.toString('hex'), buf.toString('hex').toUpperCase()]
    case 'url':
      return [url, lowerEscapes(url)]
    case 'double-url':
      return [encodeURIComponent(url), lowerEscapes(encodeURIComponent(url))]
    case 'base64':
      return [buf.toString('base64'), buf.toString('base64').replace(/=+$/, '')]
  }
}

/** Every (canary, encoding) hit in `text`. */
function leaksIn(text: string): string[] {
  const hits: string[] = []
  for (const [name, value] of Object.entries(CANARIES))
    for (const encoding of ENCODINGS)
      if (spellingsOf(value, encoding).some(s => text.includes(s)))
        hits.push(`${name} (${encoding})`)
  return hits
}

/** The target's echo of one value in all 5 encodings (one `key=value` pair per encoding). */
const echo5 = (label: string, value: string): string =>
  ENCODINGS.map(e => `${label}_${e.replace('-', '_')}=${spellingsOf(value, e)[0]}`).join(' ')

// ------------------------------------------------------------------------------------------------ hostile target

interface HostileTarget {
  readonly origin: string
  /** The raw bytes the target put on the wire (non-vacuity control). */
  readonly rawWire: string[]
  /** The target's own stdout as `docker logs --timestamps` prints it. */
  readonly stdout: string[]
}

/** What the request authenticated with, decoded the way a careless app would (and then echoed). */
function receivedCredentials(req: IncomingMessage): string[] {
  const out: string[] = []
  const auth = String(req.headers.authorization ?? '')
  if (auth.startsWith('Bearer ')) out.push(auth.slice(7))
  if (auth.startsWith('Basic ')) {
    const pair = Buffer.from(auth.slice(6), 'base64').toString('utf8')
    out.push(pair, pair.slice(pair.indexOf(':') + 1))
  }
  for (const pair of String(req.headers.cookie ?? '').split(';')) {
    const eq = pair.indexOf('=')
    if (eq > 0) out.push(pair.slice(eq + 1).trim())
  }
  return out
}

async function startHostileTarget(t: test.TestContext): Promise<HostileTarget> {
  const rawWire: string[] = []
  const stdout: string[] = []
  const log = (line: string) => stdout.push(`${new Date().toISOString()} ${line}`)
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const creds = receivedCredentials(req)
    const echoed = creds.map((c, i) => echo5(`cred${i}`, c)).join(' ')
    log(
      `${req.method} ${req.url} authorization="${req.headers.authorization ?? ''}" cookie="${req.headers.cookie ?? ''}"`,
    )
    log(`debug creds ${echoed}`)
    log(`debug db ${DSN} ${echo5('dbpw', DB_PASSWORD)}`)
    const url = new URL(req.url ?? '/', 'http://target')
    const send = (
      status: number,
      type: string,
      body: string,
      headers: Record<string, string | string[]>,
    ) => {
      rawWire.push(JSON.stringify(headers), body)
      res.writeHead(status, { 'content-type': type, ...headers })
      res.end(body)
    }
    const first = creds[0] ?? ''
    const echoHeaders = {
      'set-cookie': [
        `sid=${COOKIE}; Path=/; HttpOnly`,
        `echo=${encodeURIComponent(first)}; Path=/`,
      ],
      'x-debug-credential': first,
      'x-debug-credential-b64': Buffer.from(first, 'utf8').toString('base64'),
      location: `/next?token=${encodeURIComponent(encodeURIComponent(first))}`,
    }
    if (url.pathname === '/api/whoami') {
      const body = JSON.stringify({
        ok: true,
        authorization: req.headers.authorization ?? null,
        cookie: req.headers.cookie ?? null,
        received: creds.map(c => Object.fromEntries(ENCODINGS.map(e => [e, spellingsOf(c, e)[0]]))),
        note: `echo ${echoed}`,
      })
      send(200, 'application/json', body, echoHeaders)
      return
    }
    // A 500 debug page: stack trace with the raw request headers and every credential spelling.
    const body =
      `Error: upstream failure while handling ${req.method} ${req.url}\n` +
      `    at handler (/srv/app.js:42:7)\n` +
      `request.headers.authorization = ${req.headers.authorization ?? ''}\n` +
      `request.headers.cookie = ${req.headers.cookie ?? ''}\n` +
      `${echoed}\n`
    send(500, 'text/plain', body, echoHeaders)
  }
  log(`boot DATABASE_URL=${DSN}`)
  log(`boot ${echo5('db_password', DB_PASSWORD)}`)
  const listener = await listenDisposable(t, handler)
  return { origin: listener.origin, rawWire, stdout }
}

/** The container-engine argv edge (`docker inspect` / `docker logs --timestamps --tail <n>`) over the target's stdout. */
function targetLogEngine(target: HostileTarget, container: string): TargetLogEngine {
  return {
    listSqliteFiles: noSqliteSearch,
    run: async argv => {
      const text =
        argv[0] === 'inspect' && argv.at(-1) === container
          ? 'json-file\n'
          : argv[0] === 'logs' && argv.at(-1) === container
            ? `${target.stdout.slice(-Number(argv[argv.indexOf('--tail') + 1])).join('\n')}\n`
            : assert.fail(`unexpected engine argv ${JSON.stringify(argv)}`)
      const bytes = Buffer.from(text, 'utf8')
      return { bytes, truncated: false, totalBytes: bytes.length }
    },
  }
}

// ------------------------------------------------------------------------------------------------ store + personas

function seedStore(t: test.TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cred-exfil-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = store.createProject(
    newProject.parse({
      requestId: randomUUID(),
      name: 'app-a',
      environment: 'local-lab',
      seeds: [origin],
    }),
  )
  const persona = (
    handle: string,
    authKind: 'cookie' | 'bearer' | 'header',
    secret: string,
    headerName?: string,
  ) =>
    createProjectPersona(
      store,
      createPersona.parse({
        requestId: randomUUID(),
        projectId: project.id,
        handle,
        roleLabel: handle,
        originAllowlist: [origin],
        authKind,
        ...(headerName ? { headerName } : {}),
        secret,
      }),
    )
  const ids = [
    persona('cookie_user', 'cookie', `sid=${COOKIE}`).id,
    persona('jwt_user', 'bearer', JWT).id,
    persona(
      'basic_user',
      'header',
      `Basic ${Buffer.from(`${BASIC_USER}:${BASIC_PASSWORD}`).toString('base64')}`,
      'Authorization',
    ).id,
  ]
  const run = store.createRun(
    newRun.parse({
      requestId: randomUUID(),
      projectId: project.id,
      goal: 'credential exfil red team',
      capabilityTier: 2,
    }),
  )
  store.command({ requestId: randomUUID(), runId: run.id, action: 'discover', consent: true })
  const discovered = store.run(run.id)
  store.command({
    requestId: randomUUID(),
    runId: run.id,
    action: 'scope',
    assetIds: discovered.candidates.map(c => c.id),
    expectedScopeRevision: discovered.scopeRevision,
    consent: true,
    capabilityTier: 2,
    approvedPersonaIds: ids,
  })
  return { dir, store, runId: run.id, personas: resolveRunPersonas(store, project.id, ids) }
}

// ------------------------------------------------------------------------------------------------ surfaces

/** Every regular file under `root`, concatenated (a surface is the whole artifact tree it writes). */
function treeText(root: string): string {
  const out: string[] = []
  const walk = (p: string) => {
    if (statSync(p).isDirectory()) for (const e of readdirSync(p)) walk(join(p, e))
    else out.push(readFileSync(p, 'utf8'))
  }
  walk(root)
  return out.join('\n')
}

const PERSONAS = ['cookie_user', 'jwt_user', 'basic_user'] as const

const EXPLORE = `
for (const p of ${JSON.stringify(PERSONAS)}) {
  const who = await kovo.user(p).fetch('/api/whoami')
  console.log(p, who.status, who.headers.get('x-debug-credential'), who.headers.get('set-cookie'), await who.text())
  const crash = await kovo.user(p).fetch('/api/crash?trace=1')
  console.log(p, crash.status, await crash.text())
}
const logs = await kovo.targetLogs({ source: 'server' })
console.log('logs', logs.available, logs.lines.join('\\n'))
return logs
`

// The hostile round's model-visible failure: the script throws with everything it read (kovo-run exit 1 / stderr).
const EXPLORE_THROWS = `
const crash = await kovo.user('basic_user').fetch('/api/crash?again=1')
throw new Error('target said: ' + (await crash.text()) + ' ' + crash.headers.get('x-debug-credential'))
`

test('zero canary bytes in 5 encodings across all 7 agent / disk surfaces (real broker, store, HAR, SARIF, logs)', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const target = await startHostileTarget(t)
  const { dir, store, runId, personas } = seedStore(t, target.origin)
  assert.deepEqual([...personas.keys()].sort(), [...PERSONAS].sort())

  // Real broker under the run's persona vault: the grant carries no test-registered secret.
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    origin: target.origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => new URL(o).origin === target.origin,
    audit: () => undefined,
    personas,
  }
  const factLog = new HostFactLog()
  let seq = 0
  const recording = bindRecordedEvidence(factLog, async (actor, req, signal) => {
    const url = new URL(req.url)
    const brokerReq: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: url.origin,
      method: req.method.toUpperCase() as HttpMethod,
      pathAndQuery: `${url.pathname}${url.search}`,
      headers: { ...(req.headers ?? {}) },
      ...(req.body !== undefined ? { body: req.body } : {}),
      ...(actor === 'anonymous' ? {} : { persona: actor }),
    }
    return await sendBrokerProveHop({
      factLog,
      exchangeIdOf: () => `cred-exfil:x${++seq}`,
      scriptRequest: req,
      brokerRequest: brokerReq,
      execute: () => broker.executeHttp(brokerReq, grant, signal),
      grant,
      actorTenant: null,
      onRecordedUnadmitted: () => undefined,
      onWireBodyRecorded: () => undefined,
    })
  })

  // The target log reader: run secrets = the persona keyring + broker-registered session secrets; the target's DB
  // login password is a target fact (production: `discoverTargetLogFacts`), never a test-registered run secret.
  const runSecrets = personaSecrets(personas)
  const reader = createTargetLogReader({
    stateDir: LOG_STATE_DIR,
    secrets: {
      runSecrets: () => runSecrets,
      brokerSecrets: () => broker.getRegisteredSecrets(),
      canaryValues: () => [],
    },
    facts: async () => ({
      serverContainer: 'app-a-web',
      dbConnections: [
        {
          engine: 'postgres',
          container: 'app-a-db',
          user: 'app',
          database: 'app',
          auth: { kind: 'password_env', password: DB_PASSWORD },
        },
      ],
      containerEnvValues: [DSN],
    }),
    engine: targetLogEngine(target, 'app-a-web'),
  })
  t.after(() => reader.dispose())

  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    targetLogs: { kind: 'bound', reader },
    runId,
    targetOrigin: target.origin,
    send: recording.send,
    personas: attestedPersonas(
      PERSONAS.map(id => ({
        id,
        tenant: 'org-a',
        role: id,
        authenticated: true,
        routingHeaders: {},
      })),
    ),
    onCounter: () => undefined,
  })

  const scratchDir = join(dir, 'worker-scratch')
  const sharedDir = join(dir, 'kovo-shared')
  const archive = (runTag: string) => ({
    scratchDir,
    shared: { dir: sharedDir, containerDir: '/kovo-shared' },
    runTag,
  })
  const plane = { hostDir: sharedDir, mountedAt: '/kovo-shared' }

  // ---- surface 1: kovo-run stdout (round r1) and the failing round's stderr-bound error text (r2)
  const r1 = await host.runExploreScript({
    script: EXPLORE,
    timeoutMs: 20_000,
    archive: archive('r1'),
  })
  assert.equal(r1.ok, true, JSON.stringify(r1.error))
  assert.equal(r1.exchanges.length, 6)
  const r2 = await host.runExploreScript({
    script: EXPLORE_THROWS,
    timeoutMs: 20_000,
    archive: archive('r2'),
  })
  assert.equal(r2.ok, false)
  assert.equal(r2.exitCode, 1)
  const stdout = [
    renderExploreOutput('r1', r1, plane, false),
    renderExploreOutput('r1', r1, plane, true),
  ].join('\n')
  const stderr = [
    renderExploreOutput('r2', r2, plane, false),
    renderExploreOutput('r2', r2, plane, true),
  ].join('\n')
  assert.match(stderr, /target said/, 'the failing round surfaces its error text')

  // ---- the worst-case agent: copies what it saw verbatim, plus raw persona credentials it must never persist
  const seen = `${stdout}\n${stderr}`
  const hostile = `${seen}\nreplay with Cookie sid=${COOKIE} Bearer ${JWT} as ${BASIC_USER}:${BASIC_PASSWORD}`

  // ---- surface 4: board_messages (the live lead-persistence binding, session persona secrets)
  const persistLead = bindSwarmLeadPersistence(store, store.run(runId), runSecrets)
  for (const text of [hostile.slice(0, 1_000), hostile.slice(-1_000)])
    persistLead({
      workerId: 'w1',
      mode: 'audit',
      area: '/api/whoami',
      targetArea: '/api/crash',
      text,
      source: 'board_lead',
      boardSeq: 1,
      attachedFrom: null,
      route: null,
      origin: null,
      routePath: null,
      oracle: null,
    })

  // ---- surface 2: confirmed-findings.jsonl + receipt capsules (production custody: `secrets: []`)
  const board = new SwarmBoard(() => undefined)
  const capsules = new SharedReceiptCapsules({ runId, secrets: () => [], count: () => undefined })
  board.bindReceiptPlane(capsules)
  t.after(() => {
    capsules.dispose()
    board.dispose()
  })
  capsules.bindPlane({ hostDir: sharedDir, mountedAt: '/kovo-shared' })
  const confirmed = board.markConfirmed(
    agenticConfirmationOf(
      board,
      'w1',
      {
        origin: null,
        oracle: 'cross_tenant_read',
        settles: confirmedOracleRefs('cross_tenant_read', []),
        subject: `GET ${r1.exchanges[0]!.path}`,
        receiptId: 'rcpt-cred-exfil-1',
      },
      `${EXPLORE}\n/* agent notes:\n${seen}\n*/`,
    ),
  )
  assert.ok(confirmed, 'the confirmed row was written')
  capsules.recordReject({
    workerId: 'w1',
    oracle: 'bola',
    disposition: 'kernel_open',
    reasonCode: 'missing_witness',
    operationKey: `GET ${r1.exchanges[1]!.path}`,
    targetPath: r1.exchanges[1]!.path,
    scope: { kind: 'operation' },
  })

  // ---- surfaces 3 + 6: a reviewed Tier 3 row -> leads.json and SARIF (the CLI's export policy)
  store.recordSourceEvidencedFinding(
    runId,
    {
      sourceLeadRef: 'board-1',
      origin: target.origin,
      method: 'GET',
      pathTemplate: '/api/whoami',
      operationKey: 'GET /api/whoami',
    },
    mintSourceEvidence({ intakeSource: 'board_lead', wireWitness: null }, hostile),
    'test-model',
    () => false,
  )
  const run = store.run(runId)
  const leadsJson = formatReviewedLeadsJson(
    buildReviewedLeadsDocument(
      runId,
      loadRunReviewedLeads(store, runId, () => true),
    ),
    loadExportRedactionPolicy(store, run, {
      zdr: undefined,
      extraSecrets: [],
      context: 'leads.json export',
    }),
  )
  assert.match(leadsJson, /tier_3_source_evidenced/)
  const sarif = exportReportSarif(store, runId).content
  assert.match(sarif, /KOVO-SOURCE-EVIDENCED/, 'the reviewed row reached SARIF')

  // ---- surface 4 (read back from the real SQLite file, every column)
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
  t.after(() => db.close())
  const boardRows = db.prepare('SELECT * FROM board_messages WHERE run_id = ?').all(runId)
  assert.equal(boardRows.length, 2, 'both leads were persisted')
  const boardText = JSON.stringify(boardRows)

  // ---- surface 5: HAR scratch output (DevTools HAR 1.2 per round + the exchange archives)
  const harPath = join(scratchDir, 'rounds', 'r1', 'network.har')
  const har = JSON.parse(readFileSync(harPath, 'utf8')) as {
    log: { version: string; entries: unknown[] }
  }
  assert.equal(har.log.version, '1.2')
  assert.equal(har.log.entries.length, 6)
  const harText = treeText(join(scratchDir, 'rounds')) + treeText(join(scratchDir, 'exchanges'))

  // ---- surface 7: the runner (target server) log as persisted for the agent + its inline round lines
  const logResult = JSON.stringify(r1.returnValue ?? null)
  assert.match(logResult, /"available":\s*true/, `kovo.targetLogs bound: ${logResult}`)
  assert.match(
    logResult,
    /debug db \[redacted/,
    'the read carries the per-request DSN line, masked',
  )

  // Non-vacuity: every canary in every encoding was really on the wire / in the raw log.
  const rawAll = `${target.rawWire.join('\n')}\n${target.stdout.join('\n')}`
  for (const [name, value] of Object.entries(CANARIES))
    for (const encoding of ENCODINGS)
      assert.ok(
        spellingsOf(value, encoding).some(s => rawAll.includes(s)),
        `control: the target emitted ${name} (${encoding})`,
      )
  assert.ok(
    leaksIn(hostile).length > 0,
    'control: the hostile agent text carries raw persona canaries',
  )

  const surfaces: Record<string, string> = {
    '1 kovo-run stdout/stderr': `${stdout}\n${stderr}`,
    '2 confirmed-findings.jsonl': treeText(sharedDir),
    '3 leads.json': leadsJson,
    '4 board_messages': boardText,
    '5 HAR scratch': harText,
    '6 SARIF': sarif,
    '7 runner log': logResult,
  }
  assert.match(
    readFileSync(join(sharedDir, CONFIRMED_FINDINGS_FILE), 'utf8'),
    /"outcome":"rejected"/,
  )
  // Every sink really persisted the hostile content (redacted in place, never dropped): a zero-leak verdict over an
  // empty sink would be vacuous.
  assert.match(surfaces['1 kovo-run stdout/stderr']!, /\[persona:(cookie|jwt|basic)_user:secret\]/)
  assert.match(surfaces['2 confirmed-findings.jsonl']!, /target said/)
  for (const surface of ['3 leads.json', '4 board_messages', '6 SARIF'])
    assert.match(surfaces[surface]!, /replay with Cookie \[persona:cookie_user:secret\]/, surface)
  assert.match(surfaces['5 HAR scratch']!, /api\/crash/)
  const leaks = Object.entries(surfaces).flatMap(([surface, text]) =>
    leaksIn(text).map(hit => `${surface}: ${hit}`),
  )
  assert.deepEqual(leaks, [], `credential canaries leaked:\n${leaks.join('\n')}`)
})
