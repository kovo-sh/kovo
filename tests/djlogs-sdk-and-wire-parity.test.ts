/**
 * DJ-LOGS S2: `kovo.targetLogs(opts?)` end to end over a real 127.0.0.1 target whose handlers append their own server
 * and SQL lines to the zero-Docker loopback log ring (`createLoopbackLogRing`, the reader `LabRunner` hands a target
 * nothing else attached), read through the real prove host, sandbox and log-only sanitizer:
 *   (a) an opaque 0-byte 422 / bare 500 surfaces the redacted server error via `since: res`, and the explore output
 *       carries the opaque-failure hint exactly once (never on a clean round or an unbound port);
 *   (b) `source: 'sql'` shows the vulnerable unscoped `WHERE id = ?` beside its clean twin's
 *       `WHERE id = ? AND office_id = ?`, with every literal and the principal_b canary redacted;
 *   (c) a `--prove` round answers `{ available: false, reason: 'proof_round' }` and never touches the reader;
 *   (d) a read past the inline window spills every redacted line to `/kovo-scratch/logs/r<N>-<k>.log`.
 * Negative controls: a foreign cursor fails closed (`read_error`), an unknown option is `sandbox_api_misuse`, an
 * unbound port answers the typed `no_lab_target` and renders no hint.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { TargetLogReaderPort } from '../src/server/core/ports/kovo-scan-runtime-logs.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { seamLogsPort } from '../src/server/engine/coding-swarm/seam-logs-port.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createTargetLogSanitizer } from '../src/server/runtime/lab/log-sanitizer.ts'
import {
  createLoopbackLogRing,
  type LoopbackLogRing,
} from '../src/server/runtime/lab/target-log-reader.ts'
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

/** A loopback target app (app-a) that writes its own server / SQL log lines into `ring` as it serves. */
function startTarget(ring: LoopbackLogRing, variant: Variant): Promise<Server> {
  const server = createServer((req, res) => {
    const log = (channel: 'server' | 'sql', line: string) => ring.append(channel, line, Date.now())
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
  let ring: LoopbackLogRing
  before(async () => {
    ring = createLoopbackLogRing(sanitizer())
    server = await startTarget(ring, 'vulnerable')
  })
  after(() => stopTarget(server))

  test('the 0-byte 422 and the bare 500 read their own redacted server lines; the hint renders once', async () => {
    ring.append('server', '[server] stale line from before the round', Date.now() - 60_000)
    const dir = scratch()
    const out = await hostFor(originOf(server), { kind: 'bound', reader: ring }).runExploreScript({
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
    assert.deepEqual(doc.pdfLog.lines, [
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
    const clean = await hostFor(originOf(server), { kind: 'bound', reader: ring }).runExploreScript(
      {
        script: `await kovo.http('bob', '/api/v2/notes/${NOTE_ID}')`,
        archive: archiveOf(dir, 'r4'),
      },
    )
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
    const out = await hostFor(originOf(server), { kind: 'bound', reader: ring }).runExploreScript({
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
    const ring = createLoopbackLogRing(sanitizer())
    const server = await startTarget(ring, variant)
    try {
      const out = await hostFor(originOf(server), { kind: 'bound', reader: ring }).runExploreScript(
        {
          script: `
          await kovo.http('bob', '/api/v2/notes/${NOTE_ID}')
          console.log(JSON.stringify(await kovo.targetLogs({ source: 'sql' })))
        `,
        },
      )
      const read = printed<LogRead>(out)
      assert.equal(read.available, true, JSON.stringify(read))
      return read.lines!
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
    const ring = createLoopbackLogRing(sanitizer())
    const server = await startTarget(ring, 'vulnerable')
    try {
      const reader = countingReader(ring)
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
    const ring = createLoopbackLogRing(sanitizer())
    const server = await startTarget(ring, 'vulnerable')
    const counters: string[] = []
    try {
      const dir = scratch()
      const out = await hostFor(
        originOf(server),
        { kind: 'bound', reader: ring },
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
  const ring = createLoopbackLogRing(sanitizer())
  const bound: ProveLogsPort = { kind: 'bound', reader: ring }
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
