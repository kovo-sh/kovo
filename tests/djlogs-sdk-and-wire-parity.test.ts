/**
 * DJ-LOGS S2: `kovo.targetLogs(opts?)` end to end over a real 127.0.0.1 target whose handlers append their own server
 * and SQL lines to a hermetic container engine (`appLogs`: `docker logs` of its `web` / Postgres `db` containers), read
 * through the real target log reader (`createTargetLogReader`), prove host, sandbox and log-only sanitizer:
 *   (a) an opaque 0-byte 422 / bare 500 surfaces the redacted server error via `since: res`, and the explore output
 *       carries the opaque-failure hint exactly once (never on a clean round or an unbound port);
 *   (b) `source: 'sql'` (armed by a first read, as a live Postgres statement log is) shows the vulnerable unscoped
 *       `WHERE id = ?` beside its clean twin's `WHERE id = ? AND office_id = ?`, every literal and canary redacted;
 *   (c) a `--prove` round answers `{ available: false, reason: 'proof_round' }` and never touches the reader;
 *   (d) a read past the inline window spills every redacted line to `/kovo-scratch/logs/r<N>-<k>.log`.
 * Negative controls: a foreign cursor fails closed (`read_error`), an unknown option is `sandbox_api_misuse`, an
 * unbound port answers the typed `no_lab_target` and renders no hint.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { TargetLogReaderPort } from '../src/server/core/ports/kovo-scan-runtime-logs.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import {
  seamLogsPort,
  sessionTargetLogs,
} from '../src/server/engine/coding-swarm/seam-logs-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { getSharedLabRunner, peekSharedLabRunner } from '../src/server/lab-runner.ts'
import { createTargetLogSanitizer } from '../src/server/runtime/lab/log-sanitizer.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createTargetLogReader } from '../src/server/runtime/lab/target-log-reader.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveLogsPort } from '../src/server/verify/coding-prove/prove-logs.ts'
import { consoleTextOf } from './helpers/console-notes.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testCredentialFingerprint,
} from './helpers/prove-host-test-ports.ts'

const ALICE_PASSWORD = 'Pa55-w0rd-alice-7731xq'
const PRINCIPAL_B_CANARY = 'kovo_tc_b71c4d8e9f3a'
const NOTE_ID = 'nt_8f2c'
const OFFICE_ID = 'office_b_4471'
const NOISE_LINES = 80
const HINT =
  "hint: opaque 5xx/422 in this round; inspect redacted logs via await kovo.targetLogs({ since: 'round' })"

type Variant = 'vulnerable' | 'clean_twin'

/** The log-only sanitizer over this suite's run secrets (alice's password) and principal_b's canary marker. */
const sanitizer = () =>
  createTargetLogSanitizer({
    runSecrets: () => [{ value: ALICE_PASSWORD, placeholder: '[persona:alice:password]' }],
    brokerSecrets: () => [],
    canaryValues: () => [PRINCIPAL_B_CANARY],
    dbConnections: () => [],
    containerEnvValues: () => [],
  })

/** The stamp-less text of a reader line (`<RFC 3339> <text>`). */
const textOf = (line: string): string => line.slice(line.indexOf(' ') + 1)

/**
 * A hermetic container engine over an app's own log lines: `docker logs --tail <n>` of `web` (server) / `db` (a
 * Postgres statement log, whose arm execs answer `logging_collector = off`), every argv admitted by SANDBOX-RULE.
 */
function appLogs() {
  const lines = { server: [] as string[], sql: [] as string[] }
  const log = (channel: 'server' | 'sql', line: string, atMs = Date.now()): void =>
    void lines[channel].push(`${new Date(atMs).toISOString()} ${line}`)
  const reader = createTargetLogReader({
    sanitizer: sanitizer(),
    scope: async () => ({
      kind: 'resolved',
      serverContainer: 'web',
      dbConnections: [
        {
          engine: 'postgres',
          container: 'db',
          user: 'app',
          database: 'app',
          auth: { kind: 'container_local' },
        },
      ],
    }),
    engine: {
      run: async argv => {
        assertSandboxRuleArgv(argv, 'lab')
        const out = (text: string) => {
          const bytes = Buffer.from(text, 'utf8')
          return { bytes, truncated: false, totalBytes: bytes.length }
        }
        if (argv[0] === 'inspect') return out('json-file\n')
        if (argv[0] === 'logs') {
          const tail = Number(argv[argv.indexOf('--tail') + 1])
          const all = argv.at(-1) === 'db' ? lines.sql : lines.server
          return out(`${all.slice(Math.max(0, all.length - tail)).join('\n')}\n`)
        }
        return out(argv.includes('--command=SHOW logging_collector') ? 'off\n' : '')
      },
    },
  })
  return { log, reader }
}

type AppLogs = ReturnType<typeof appLogs>

/** A loopback target app (app-a) that writes its own server / SQL log lines into `logs` as it serves. */
function startTarget(logs: AppLogs, variant: Variant): Promise<Server> {
  const server = createServer((req, res) => {
    const log = (channel: 'server' | 'sql', line: string) => logs.log(channel, line)
    const path = new URL(req.url ?? '/', 'http://x').pathname
    req.resume()
    req.on('end', () => {
      if (req.method === 'POST' && path === `/api/v2/notes/${NOTE_ID}/share`) {
        log(
          'server',
          `[server] ShareValidationError: recipients must be an array (owner=${PRINCIPAL_B_CANARY}, ` +
            `auth=${ALICE_PASSWORD})`,
        )
        res.writeHead(422).end()
      } else if (path === '/api/v2/invoices/512/pdf') {
        log(
          'server',
          "[server] TypeError: Cannot read properties of undefined (reading 'lineItems')",
        )
        res.writeHead(500, { 'content-type': 'text/html' }).end('<h1>Internal Server Error</h1>')
      } else if (path === `/api/v2/notes/${NOTE_ID}`) {
        const scope = variant === 'clean_twin' ? ` AND office_id = '${OFFICE_ID}'` : ''
        log('sql', `SELECT * FROM notes WHERE id = '${NOTE_ID}'${scope}`)
        log('sql', `INSERT INTO audit (actor, note) VALUES ('${PRINCIPAL_B_CANARY}', 7)`)
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"id":"nt_8f2c"}')
      } else if (path === '/noise') {
        for (let i = 0; i < NOISE_LINES; i += 1)
          log('server', `[server] GET /noise step=${i} owner=${PRINCIPAL_B_CANARY}`)
        res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
      } else {
        res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
      }
    })
  })
  return new Promise(resolve => server.listen(0, '127.0.0.1', () => resolve(server)))
}

/** Teardown of a loopback target: drop keep-alive sockets, then stop listening. */
function stopTarget(server: Server): void {
  server.closeAllConnections()
  server.close()
}

const originOf = (server: Server) => `http://127.0.0.1:${(server.address() as AddressInfo).port}`

function hostFor(origin: string, targetLogs: ProveLogsPort, counters: string[] = []) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    targetLogs,
    runId: 'djlogs-s2',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't2', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req, signal) => {
      const r = await fetch(req.url, {
        method: req.method,
        ...(req.headers ? { headers: req.headers } : {}),
        ...(req.body !== undefined ? { body: req.body } : {}),
        signal,
      })
      return {
        status: r.status,
        headers: Object.fromEntries(r.headers),
        body: await r.text(),
        credentialFingerprint: testCredentialFingerprint(persona),
      }
    },
    onCounter: name => void counters.push(name),
  })
}

/** A reader that counts every read it forwards (a proof round must never reach it). */
function countingReader(inner: TargetLogReaderPort): TargetLogReaderPort & { reads: number } {
  const port = {
    reads: 0,
    read: (q: Parameters<TargetLogReaderPort['read']>[0], s?: AbortSignal) => {
      port.reads += 1
      return inner.read(q, s)
    },
    dispose: () => inner.dispose(),
  }
  return port
}

const dirs: string[] = []
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-djlogs-s2-'))
  dirs.push(dir)
  return dir
}
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

const archiveOf = (dir: string, runTag: string) => ({
  scratchDir: dir,
  runTag,
  shared: { dir: join(dir, 'shared'), containerDir: '/kovo-shared' },
})

/** The JSON document the script printed as its last console line. */
function printed<T>(out: ExploreScriptOutcome): T {
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return JSON.parse(out.consoleLines.at(-1)!) as T
}

function rendered(id: string, out: ExploreScriptOutcome, dir: string): string {
  return renderExploreOutput(
    id,
    out,
    { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' },
    false,
    {
      kind: 'none',
    },
  )
}

const countOf = (text: string, needle: string) => text.split(needle).length - 1

interface LogRead {
  readonly available: boolean
  readonly reason?: string
  readonly lines?: readonly string[]
  readonly path?: string
  readonly truncated?: boolean
}

describe('(a) opaque 422 / 500 -> redacted server error via since: res + a one-shot hint', () => {
  let server: Server
  let logs: AppLogs
  before(async () => {
    logs = appLogs()
    server = await startTarget(logs, 'vulnerable')
  })
  after(() => stopTarget(server))

  test('the 0-byte 422 and the bare 500 read their own redacted server lines; the hint renders once', async () => {
    logs.log('server', '[server] stale line from before the round', Date.now() - 60_000)
    const dir = scratch()
    const out = await hostFor(originOf(server), {
      kind: 'bound',
      reader: logs.reader,
    }).runExploreScript({
      script: `
        const share = await kovo.http('alice', 'POST /api/v2/notes/${NOTE_ID}/share', { json: { recipients: 'b@example.test' } })
        const shareLog = await kovo.targetLogs({ since: share })
        const pdf = await kovo.http('bob', '/api/v2/invoices/512/pdf')
        const pdfLog = await kovo.targetLogs({ since: pdf, grep: 'typeerror' })
        console.log(JSON.stringify({ statuses: [share.status, pdf.status], shareLog, pdfLog }))
      `,
      archive: archiveOf(dir, 'r3'),
    })
    const doc = printed<{ statuses: number[]; shareLog: LogRead; pdfLog: LogRead }>(out)
    assert.deepEqual(doc.statuses, [422, 500])
    assert.equal(doc.shareLog.available, true)
    const shareText = doc.shareLog.lines!.join('\n')
    assert.match(shareText, /ShareValidationError: recipients must be an array/)
    assert.ok(shareText.includes('[persona:alice:password]'), shareText)
    assert.ok(
      !shareText.includes('stale line'),
      'a line from before the send is outside its window',
    )
    assert.deepEqual(doc.pdfLog.lines?.map(textOf), [
      "[server] TypeError: Cannot read properties of undefined (reading 'lineItems')",
    ])
    const raw = JSON.stringify(out)
    for (const secret of [ALICE_PASSWORD, PRINCIPAL_B_CANARY])
      assert.ok(!raw.includes(secret), `${secret} reached the explore outcome`)
    assert.equal(out.targetLogs, 'bound')
    const text = rendered('r3', out, dir)
    assert.equal(countOf(text, HINT), 1, text)
    const json = JSON.parse(
      renderExploreOutput('r3', out, { hostDir: dir, mountedAt: '/kovo-shared' }, true, {
        kind: 'none',
      }),
    ) as { hint?: string }
    assert.equal(json.hint, HINT)
  })

  test('negative controls: a clean round and an unbound port carry no hint', async () => {
    const dir = scratch()
    const clean = await hostFor(originOf(server), {
      kind: 'bound',
      reader: logs.reader,
    }).runExploreScript({
      script: `await kovo.http('bob', '/api/v2/notes/${NOTE_ID}')`,
      archive: archiveOf(dir, 'r4'),
    })
    assert.equal(clean.ok, true, JSON.stringify(clean.error))
    assert.equal(countOf(rendered('r4', clean, dir), 'hint:'), 0)

    const unbound = await hostFor(
      originOf(server),
      proveHostTestPorts().targetLogs,
    ).runExploreScript({
      script: `
        await kovo.http('bob', '/api/v2/invoices/512/pdf')
        console.log(JSON.stringify(await kovo.targetLogs({ source: 'all' })))
      `,
      archive: archiveOf(dir, 'r5'),
    })
    assert.deepEqual(printed(unbound), { available: false, source: 'all', reason: 'no_lab_target' })
    assert.equal(unbound.targetLogs, undefined)
    assert.equal(countOf(rendered('r5', unbound, dir), 'hint:'), 0)
  })

  test('fail closed: a foreign cursor is read_error, an unknown option is sandbox_api_misuse', async () => {
    const out = await hostFor(originOf(server), {
      kind: 'bound',
      reader: logs.reader,
    }).runExploreScript({
      script: `
        const foreign = await kovo.targetLogs({ since: 'not-a-cursor-this-reader-minted' })
        let misuse = null
        try { await kovo.targetLogs({ since: 'round', regex: '.*' }) } catch (e) { misuse = e.reasonCode }
        console.log(JSON.stringify({ foreign, misuse }))
      `,
    })
    assert.deepEqual(printed(out), {
      foreign: { available: false, source: 'server', reason: 'read_error' },
      misuse: 'sandbox_api_misuse',
    })
  })
})

describe('(b) source: sql shows the unscoped query beside its clean twin, literals and canaries redacted', () => {
  const sqlOf = async (variant: Variant): Promise<readonly string[]> => {
    const logs = appLogs()
    const server = await startTarget(logs, variant)
    try {
      const out = await hostFor(originOf(server), {
        kind: 'bound',
        reader: logs.reader,
      }).runExploreScript({
        script: `
          await kovo.targetLogs({ source: 'sql' })
          await kovo.http('bob', '/api/v2/notes/${NOTE_ID}')
          console.log(JSON.stringify(await kovo.targetLogs({ source: 'sql' })))
        `,
      })
      const read = printed<LogRead>(out)
      assert.equal(read.available, true, JSON.stringify(read))
      return read.lines!.map(textOf)
    } finally {
      stopTarget(server)
    }
  }

  test('vulnerable twin: WHERE id = ? (no tenant predicate)', async () => {
    const lines = await sqlOf('vulnerable')
    assert.equal(lines[0], 'SELECT * FROM notes WHERE id = ?')
    assert.ok(!lines.some(l => l.includes('office_id')))
    for (const literal of [NOTE_ID, PRINCIPAL_B_CANARY])
      assert.ok(!lines.join('\n').includes(literal), `${literal} survived the SQL read`)
  })

  test('clean twin: WHERE id = ? AND office_id = ? (scoped), same redaction', async () => {
    const lines = await sqlOf('clean_twin')
    assert.equal(lines[0], 'SELECT * FROM notes WHERE id = ? AND office_id = ?')
    for (const literal of [NOTE_ID, OFFICE_ID, PRINCIPAL_B_CANARY])
      assert.ok(!lines.join('\n').includes(literal), `${literal} survived the SQL read`)
  })
})

describe('(c) a --prove round never reads target logs', () => {
  test('kovo.targetLogs answers proof_round and the reader is never called', async () => {
    const logs = appLogs()
    const server = await startTarget(logs, 'vulnerable')
    try {
      const reader = countingReader(logs.reader)
      const out = await hostFor(originOf(server), { kind: 'bound', reader }).runProofScript({
        oracle: 'tenancy_canary',
        script: `
          const res = await kovo.http('bob', '/api/v2/notes/${NOTE_ID}')
          console.log('logs', JSON.stringify(await kovo.targetLogs({ since: res, source: 'sql' })))
        `,
      })
      assert.equal(out.confirmed, false)
      const text = consoleTextOf(out)
      assert.match(
        text,
        /^logs \{"available":false,"source":"sql","reason":"proof_round"\}$/m,
        text,
      )
      assert.equal(reader.reads, 0, 'a proof round must never call the reader')
    } finally {
      stopTarget(server)
    }
  })
})

describe('(d) an oversized read spills every redacted line to /kovo-scratch/logs/', () => {
  test('the inline tail is bounded and r<N>-<k>.log holds the full redacted read', async () => {
    const logs = appLogs()
    const server = await startTarget(logs, 'vulnerable')
    const counters: string[] = []
    try {
      const dir = scratch()
      const out = await hostFor(
        originOf(server),
        { kind: 'bound', reader: logs.reader },
        counters,
      ).runExploreScript({
        script: `
          await kovo.http('alice', '/noise')
          const first = await kovo.targetLogs({ tail: ${NOISE_LINES} })
          const second = await kovo.targetLogs({ since: 'round', tail: ${NOISE_LINES} })
          const facts = { truncated: first.truncated, n: first.lines.length, last: first.lines.at(-1) }
          console.log(JSON.stringify({ ...facts, first: first.path, second: second.path }))
        `,
        archive: archiveOf(dir, 'r6'),
      })
      const doc = printed<{
        truncated: boolean
        n: number
        last: string
        first: string
        second: string
      }>(out)
      assert.equal(doc.truncated, true)
      assert.ok(doc.n < NOISE_LINES)
      assert.equal(doc.first, '/kovo-scratch/logs/r6-1.log')
      assert.equal(doc.second, '/kovo-scratch/logs/r6-2.log')
      const host = join(dir, 'logs', 'r6-1.log')
      assert.ok(existsSync(host))
      const spilled = readFileSync(host, 'utf8').trimEnd().split('\n')
      assert.equal(spilled.length, NOISE_LINES)
      assert.equal(spilled.at(-1), doc.last)
      assert.ok(!spilled.join('\n').includes(PRINCIPAL_B_CANARY))
      assert.ok(counters.includes('coding_prove.target_logs.spilled'))
    } finally {
      stopTarget(server)
    }
  })
})

test('seamLogsPort: the required seam binding passes through counted by kind; a cast seam without it fails closed', () => {
  const bumps: string[] = []
  const bound: ProveLogsPort = { kind: 'bound', reader: appLogs().reader }
  assert.equal(
    seamLogsPort({ v9TargetLogs: bound }, n => void bumps.push(n)),
    bound,
  )
  const none: ProveLogsPort = { kind: 'unavailable', reason: 'no_lab_target' }
  assert.equal(
    seamLogsPort({ v9TargetLogs: none }, n => void bumps.push(n)),
    none,
  )
  const undeclared = { v9TargetLogs: undefined } as unknown as Pick<
    V9Option7ExecutionSeam,
    'v9TargetLogs'
  >
  assert.deepEqual(
    seamLogsPort(undeclared, n => void bumps.push(n)),
    none,
  )
  assert.deepEqual(bumps, [
    'kernel.target_logs_bound',
    'kernel.target_logs_unavailable',
    'kernel.target_logs_undeclared',
  ])
})

// ------------------------------------------------------------------------------------------------ live wiring

const LIVE = {
  dbPassword: 'pgSuperPw-Live-6610qz',
  envSecret: 'S3ss10n-Secret-Live-88a1Zq',
  mysqlRoot: 'myRootPw-Live-3391Xk',
  mysqlApp: 'appPw-Live-2219Mn',
  planted: 'kovo_pr_5c1e9a7d3b',
  canary: 'kovo_tc_live_4e8a1f',
  email: 'principal_b@example.test',
} as const

/**
 * A real `docker` CLI shim (spawned through `runEngineArgvTail`) over a compose project `app-a`: `web-1` publishes the
 * loopback port and logs every live secret raw; `db-pg` / `db-my` declare their official-image logins. Every argv is
 * appended to `calls.jsonl`; `@T@` stamps a line 5 s after the read (past the query-log arm).
 */
function writeDockerShim(dir: string, port: number): void {
  const containers = {
    'web-1': {
      env: [`SESSION_SECRET=${LIVE.envSecret}`, 'NODE_ENV=production'],
      ports: { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: String(port) }] },
      logs: [
        '@T0@ boot ok mode=production',
        `@T0@ db password ${LIVE.dbPassword} accepted`,
        `@T0@ session secret ${LIVE.envSecret} loaded`,
        `@T0@ served planted row ${LIVE.planted} with marker ${LIVE.canary}`,
        `@T0@ mysql root ${LIVE.mysqlRoot} app ${LIVE.mysqlApp}`,
      ],
    },
    'db-pg': {
      env: [`POSTGRES_PASSWORD=${LIVE.dbPassword}`, 'POSTGRES_USER=app', 'POSTGRES_DB=app'],
      ports: {},
      logs: [
        `@T@ LOG:  statement: INSERT INTO users (email) VALUES ('${LIVE.email}')`,
        '@T@ ERROR:  duplicate key value violates unique constraint "users_email_key"',
        `@T@ DETAIL:  Key (email)=(${LIVE.email}) already exists.`,
        `@T@ DETAIL:  Failing row contains (7, ${LIVE.email}, null).`,
      ],
    },
    'db-my': {
      env: [
        `MYSQL_ROOT_PASSWORD=${LIVE.mysqlRoot}`,
        'MYSQL_DATABASE=app',
        'MYSQL_USER=app',
        `MYSQL_PASSWORD=${LIVE.mysqlApp}`,
      ],
      ports: {},
      logs: [],
    },
  }
  writeFileSync(join(dir, 'scenario.json'), JSON.stringify({ containers, project: 'app-a' }))
  const shim = `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path')
const dir = path.dirname(process.argv[1])
const sc = JSON.parse(fs.readFileSync(path.join(dir, 'scenario.json'), 'utf8'))
const a = process.argv.slice(2)
fs.appendFileSync(path.join(dir, 'calls.jsonl'), JSON.stringify(a) + '\\n')
const out = text => { process.stdout.write(text); process.exit(0) }
const ctr = id => sc.containers[id.replace(/-lab$/, '')]
const stamp = ms => new Date(Date.now() + ms).toISOString()
if (a[0] === 'ps') {
  const f = a.indexOf('--filter')
  const ids = Object.keys(sc.containers)
  if (f === -1) out(ids.join('\\n') + '\\n')
  out(a[f + 1] === 'label=com.docker.compose.project=' + sc.project ? ids.join('\\n') + '\\n' : '')
}
if (a[0] === 'inspect') {
  const fmt = a[a.indexOf('--format') + 1]
  const ids = a.slice(a.indexOf('--format') + 2)
  if (fmt.includes('LogConfig')) out('json-file\\n')
  if (fmt.startsWith('[{{json .Id}},{{json .NetworkSettings.Ports}}'))
    out(ids.map(id => JSON.stringify([id, ctr(id).ports, { 'com.docker.compose.project': sc.project }])).join('\\n') + '\\n')
  if (fmt.startsWith('[{{json .Name}}')) out(JSON.stringify(['/' + ids[0], ctr(ids[0]).env, '/', [], null]) + '\\n')
}
if (a[0] === 'logs')
  out(ctr(a.at(-1)).logs.map(l => l.replace('@T0@', stamp(-1000)).replace('@T@', stamp(5000))).join('\\n') + '\\n')
if (a[0] === 'exec') {
  const cmd = a.find(x => x.startsWith('--command=') && !x.includes("log_statement = 'none'"))
  if (cmd === '--command=SHOW logging_collector') out('off\\n')
  const sql = a.find(x => x.startsWith('--execute=')) || ''
  if (sql.includes('@@GLOBAL.general_log')) out('0\\tFILE\\n')
  if (sql.includes('FROM mysql.general_log')) {
    const stmt = "SELECT * FROM notes WHERE owner = '${LIVE.email}'"
    out((BigInt(Date.now() + 5000) * 1000n) + '\\t' + Buffer.from(stmt).toString('hex').toUpperCase() + '\\n')
  }
  out('')
}
process.stderr.write('unhandled ' + JSON.stringify(a)); process.exit(1)
`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
}

/** A minimal live session: persona canary + planted row, one broker secret, the scope's deferred disposers. */
function liveSession(runId: string, primaryOrigin: string) {
  const deferred: (() => Promise<void>)[] = []
  const session = {
    graph: {
      broker: { getRegisteredSecrets: () => [] },
      scope: { defer: (_name: string, fn: () => Promise<void>) => void deferred.push(fn) },
    },
    run: { id: runId },
    secrets: [],
    personas: new Map([
      [
        'principal_b',
        {
          canaryMarkers: [LIVE.canary],
          plantedRows: [{ plaintext: LIVE.planted, table: 'notes', pk: '7' }],
        },
      ],
    ]),
    primaryOrigin,
  } as unknown as Parameters<typeof sessionTargetLogs>[0]
  return { session, dispose: async () => void (await Promise.all(deferred.map(fn => fn()))) }
}

const callsOf = (dir: string): string[][] =>
  existsSync(join(dir, 'calls.jsonl'))
    ? readFileSync(join(dir, 'calls.jsonl'), 'utf8')
        .split('\n')
        .filter(l => l.length > 0)
        .map(l => JSON.parse(l) as string[])
    : []

const LIVE_SECRETS = Object.values(LIVE)

describe('(g) sessionTargetLogs live wiring over a real docker CLI shim', () => {
  const port = 18_000 + (process.pid % 1_000)
  let dir = ''
  const saved = { PATH: process.env.PATH, DOCKER_HOST: process.env.DOCKER_HOST }
  before(() => {
    dir = mkdtempSync(join(tmpdir(), 'kovo-djlogs-live-'))
    writeDockerShim(dir, port)
    process.env.PATH = `${dir}:${saved.PATH ?? ''}`
    process.env.DOCKER_HOST = 'unix:///run/kovo-test/docker.sock'
  })
  after(() => {
    process.env.PATH = saved.PATH
    if (saved.DOCKER_HOST === undefined) delete process.env.DOCKER_HOST
    else process.env.DOCKER_HOST = saved.DOCKER_HOST
    rmSync(dir, { recursive: true, force: true })
  })

  test('warm-farm attach (no LabRunner): discovers + arms Postgres / MySQL, 0 raw secret bytes, restores on dispose', async () => {
    assert.equal(peekSharedLabRunner(), undefined, 'no LabRunner in this process yet')
    const { session, dispose } = liveSession('run-attach', `http://127.0.0.1:${port}`)
    const port_ = sessionTargetLogs(session)
    assert.equal(port_.kind, 'bound')
    if (port_.kind !== 'bound') return
    const sql = await port_.reader.read({ source: 'sql' })
    assert.ok(sql.available, JSON.stringify(sql))
    assert.equal(sql.sqlStatus, 'armed_now')
    const sqlText = sql.lines.join('\n')
    assert.match(sqlText, /INSERT INTO users \(email\) VALUES \(\?\)/)
    assert.match(sqlText, /DETAIL: {2}Key \(email\)=\? already exists\./)
    assert.match(sqlText, /DETAIL: {2}Failing row contains \?\./)
    assert.match(
      sqlText,
      /SELECT \* FROM notes WHERE owner = \?/,
      'the MySQL general log is read too',
    )
    const all = await port_.reader.read({ source: 'all' })
    assert.ok(all.available, JSON.stringify(all))
    const allText = [...all.lines, all.spillBytes ?? ''].join('\n')
    assert.match(
      allText,
      /boot ok mode=production/,
      'positive control: benign server text survives',
    )
    for (const value of LIVE_SECRETS)
      assert.ok(!allText.includes(value) && !sqlText.includes(value), `leaked ${value}: ${allText}`)
    const armed = callsOf(dir).map(c => c.at(-1) ?? '')
    assert.ok(armed.includes("--command=ALTER SYSTEM SET log_statement = 'all'"))
    assert.ok(
      armed.some(c => c.includes("SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 'ON'")),
    )
    await dispose()
    const restored = callsOf(dir).map(c => c.at(-1) ?? '')
    assert.ok(restored.includes('--command=ALTER SYSTEM RESET log_statement'))
    assert.ok(restored.some(c => c.includes('TRUNCATE TABLE mysql.general_log')))
  })

  test('LabRunner mode: the CLI boot lab adopted by the scan run is read directly (its own server container)', async t => {
    const runner = getSharedLabRunner()
    const state = {
      handle: { containerName: 'web-1-lab' },
      containerIds: ['web-1-lab', 'db-pg', 'db-my'],
    }
    t.mock.method(runner.supervisor, 'getActiveRun', (id: string) =>
      id === 'boot-1' ? state : undefined,
    )
    runner.adoptLabTarget('run-lab', 'boot-1')
    // A public primary origin: the adopted lab target still binds (never the attach resolver).
    const { session, dispose } = liveSession('run-lab', 'https://app-a.example.test')
    const port_ = sessionTargetLogs(session)
    assert.equal(port_.kind, 'bound')
    if (port_.kind !== 'bound') return
    const before = callsOf(dir).length
    const all = await port_.reader.read({ source: 'all' })
    assert.ok(all.available, JSON.stringify(all))
    const calls = callsOf(dir).slice(before)
    assert.ok(calls.some(c => c.join(' ') === 'logs --timestamps --tail 40 web-1-lab'))
    assert.ok(!calls.some(c => c[0] === 'ps'), 'a lab target never runs the attach resolver')
    const text = [...all.lines, all.spillBytes ?? ''].join('\n')
    assert.match(text, /Key \(email\)=\? already exists\./)
    for (const value of LIVE_SECRETS) assert.ok(!text.includes(value), `leaked ${value}: ${text}`)
    await dispose()
  })

  test('negative control: a public non-loopback origin with a LabRunner present binds no_lab_target', () => {
    assert.ok(peekSharedLabRunner() !== undefined)
    const { session } = liveSession('run-public', 'https://app-a.example.test')
    assert.deepEqual(sessionTargetLogs(session), { kind: 'unavailable', reason: 'no_lab_target' })
  })
})
