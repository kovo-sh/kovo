/**
 * Council 2 Wave 2A (Seam Edge `E3`): the 1-request SQL Token-Containment statement probe, end to end through the
 * real prove host (`runProofScript`) -> `preparations/query-differential.ts` -> `prove-statement-probe.ts` ->
 * `projector/builders/query-differential.ts` -> the untouched kernel (`observational-quotient-adapter.ts` +
 * `sql-containment.ts`).
 *
 * The target is a REAL `127.0.0.1` `/notes?q=` handler; the "database" is the outer process edge: each request
 * appends the statement the app would have run to a Postgres `csvlog` file read through a `docker exec` executor
 * stand-in, or pushes the client's wire bytes through the real `kovo-db-tap` codecs into a real `LabTapStatementLog`
 * (MySQL / MariaDB, and the superuser-Postgres stand-in). HTTP responses never differ, so only the statement probe
 * can confirm. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import { after, describe, it } from 'node:test'
import { createDbWireDecoder } from '../src/server/runtime/lab/lab-db-wire-codecs.ts'
import type { ForkStatementJournalSpec } from '../src/server/core/ports/guest-witness-ports.ts'
import { LabTapStatementLog } from '../src/server/runtime/lab/lab-tap-statement-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  mintBreakoutCanaryValue,
  type ProveStatementJournal,
} from '../src/server/verify/coding-prove/prove-statement-probe.ts'
import { fencedCsvlogRun } from './helpers/pg-journal-fence.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const MISS = JSON.stringify({ items: [], total: 0 })
const SCRIPT = `
  const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
  for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
    await kovo.control(role, () => kovo.users.anon.fetch('/notes', { query: { q: v } }))
`
const SCRIPT_REQUESTS = 3
const LOGGER = 'exec_simple_query, postgres.c:1'

/** One PostgreSQL 16 `csvlog` row (26 columns), CSV-quoted as the server writes it. */
function pgRow(r: {
  readonly message: string
  readonly location: string
  readonly severity?: string
  readonly user?: string
  readonly detail?: string
  readonly query?: string
}): string {
  const cols = Array.from({ length: 26 }, () => '')
  cols[0] = '2026-12-24 10:00:00.001 UTC'
  cols[1] = r.user ?? 'app'
  cols[5] = '6763a1.2f'
  cols[11] = r.severity ?? 'LOG'
  cols[13] = r.message
  cols[14] = r.detail ?? ''
  cols[19] = r.query ?? ''
  cols[21] = r.location
  return `${cols.map(c => (c === '' ? '' : `"${c.replace(/"/g, '""')}"`)).join(',')}\n`
}

const select = (literal: string) => `SELECT id, title FROM notes WHERE title = '${literal}'`
/** How the app reaches its database for one `q`: the csvlog rows its server writes, and / or its client wire SQL. */
type AppDb = (q: string) => { readonly rows: readonly string[]; readonly wireSql: string }
const APPS = {
  /** Unescaped interpolation: the server's statement logger journals the client's text. */
  pg_interpolated: q => ({
    rows: [pgRow({ message: `statement: ${select(q)}`, location: LOGGER })],
    wireSql: select(q),
  }),
  /** Unescaped interpolation into a statement the parser rejects: only the `ERROR` row's `query` carries it. */
  pg_interpolated_syntax_error: q => {
    const sql = `${select(q)} ORDER BY`
    const error = { message: 'syntax error at end of input', severity: 'ERROR', query: sql }
    return { rows: [pgRow({ ...error, location: 'scanner_yyerror, scan.l:1241' })], wireSql: sql }
  },
  /** Clean twin: a bound parameter (the value only in `detail`). */
  pg_parameterized: q => ({
    rows: [
      pgRow({
        message: 'execute S_1: SELECT id, title FROM notes WHERE title = $1',
        detail: `parameters: $1 = '${q.replaceAll("'", "''")}'`,
        location: 'exec_execute_message, postgres.c:2',
      }),
    ],
    wireSql: 'SELECT id, title FROM notes WHERE title = $1',
  }),
  /** Clean twin: an ORM that escapes the literal client-side (doubled quotes). */
  pg_orm_escaped: q => {
    const sql = select(q.replaceAll("'", "''"))
    return { rows: [pgRow({ message: `statement: ${sql}`, location: LOGGER })], wireSql: sql }
  },
  /** Unescaped interpolation, the app connecting as a superuser (its server log may be silenced). */
  pg_superuser_interpolated: q => ({
    rows: [pgRow({ message: `statement: ${select(q)}`, location: LOGGER, user: 'postgres' })],
    wireSql: select(q),
  }),
  mysql_interpolated: q => ({ rows: [], wireSql: select(q) }),
  mysql_escaped: q => ({ rows: [], wireSql: select(q.replaceAll("'", "\\'")) }),
} satisfies Record<string, AppDb>

const cstr = (s: string) => Buffer.from(`${s}\0`)
const i32 = (n: number) => {
  const b = Buffer.alloc(4)
  b.writeInt32BE(n)
  return b
}
const pgMessage = (tag: string, body: Buffer) =>
  Buffer.concat([Buffer.from(tag), i32(body.length + 4), body])
function pgStartup(): Buffer {
  const body = Buffer.concat([
    i32(196608),
    cstr('user'),
    cstr('app'),
    cstr('database'),
    cstr('appdb'),
    Buffer.from([0]),
  ])
  return Buffer.concat([i32(body.length + 4), body])
}
function mysqlPacket(seq: number, payload: Buffer): Buffer {
  const head = Buffer.alloc(4)
  head.writeUIntLE(payload.length, 0, 3)
  head[3] = seq
  return Buffer.concat([head, payload])
}
function mysqlHandshakeResponse(): Buffer {
  const caps = Buffer.alloc(4)
  caps.writeUInt32LE(0x8 | 0x200 | 0x8000)
  const auth = Buffer.from('0123456789abcdef0123')
  const fixed = [caps, Buffer.alloc(4), Buffer.from([33]), Buffer.alloc(23)]
  return Buffer.concat([...fixed, cstr('app'), Buffer.from([auth.length]), auth, cstr('appdb')])
}

/** The handler feeds the tap before `res.end`, so every statement is observed by the time the fence runs. */
const drainedAtOnce = async () => ({ kind: 'drained' }) as const

/** One tapped client connection: the real `kovo-db-tap` decoder feeding a real statement log. */
function tappedConnection(log: LabTapStatementLog, connectionId: string): (sql: string) => void {
  const decoder = createDbWireDecoder(log.engine)
  const peer = { kind: 'attested', containerId: 'c-app-a', containerName: 'app-a' } as const
  const feed = (side: 'client' | 'server', bytes: Buffer) => {
    for (const event of decoder.push(side, bytes)) log.observe({ event, connectionId, peer })
  }
  if (log.engine === 'postgres') {
    feed('client', pgStartup())
    feed('server', pgMessage('R', i32(0)))
    feed('server', pgMessage('Z', Buffer.from('I')))
    return sql => feed('client', pgMessage('Q', cstr(sql)))
  }
  feed('server', mysqlPacket(0, Buffer.from([10, ...Buffer.from('8.0.46\0')])))
  feed('client', mysqlPacket(1, mysqlHandshakeResponse()))
  feed('server', mysqlPacket(2, Buffer.from([0, 0, 0, 2, 0, 0, 0])))
  return sql =>
    feed('client', mysqlPacket(0, Buffer.concat([Buffer.from([0x03]), Buffer.from(sql)])))
}

interface Lab {
  readonly journals: readonly ProveStatementJournal[]
  readonly hits: () => number
  /** Statement probes the host sent (one per proof round it ran). */
  readonly probes: number
}

/** Every proof round sent exactly the script's arms plus ONE statement probe: no six-arm window. */
function assertOneRequestRounds(lab: Lab): void {
  assert.ok(lab.probes >= 1, 'the host sent a statement probe')
  assert.equal(
    lab.hits(),
    lab.probes * (SCRIPT_REQUESTS + 1),
    'no six-arm window: the script arms plus one probe',
  )
}

const servers: Server[] = []
after(async () => {
  for (const server of servers)
    await new Promise<void>(done => {
      server.closeAllConnections()
      server.close(() => done())
    })
})

/** The app's one input: a JSON / form `q`, an `x-note` header, a `/notes/<q>` path segment, else the `q` query pair. */
function slotValueOf(req: IncomingMessage, body: string): string {
  if (body.startsWith('{')) return String((JSON.parse(body) as { q: unknown }).q)
  if (body !== '') return new URLSearchParams(body).get('q') ?? ''
  if (typeof req.headers['x-note'] === 'string') return req.headers['x-note']
  const url = new URL(req.url ?? '/', 'http://127.0.0.1')
  const segment = url.pathname.split('/')[2]
  return segment === undefined ? (url.searchParams.get('q') ?? '') : decodeURIComponent(segment)
}

/** Serve `app` on loopback; `journals`: which statement journals the run attached (`csvlog` file and / or a tap). */
async function prove(
  app: AppDb,
  attach: { readonly csvlog: boolean; readonly tap: 'postgres' | 'mysql' | null },
  script: string = SCRIPT,
  status = 200,
) {
  let csv = ''
  let hits = 0
  const tapLog = attach.tap === null ? null : new LabTapStatementLog(attach.tap, drainedAtOnce)
  const wire = tapLog === null ? null : tappedConnection(tapLog, 'conn-1')
  const server = createServer(async (req, res) => {
    hits += 1
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const q = slotValueOf(req, Buffer.concat(chunks).toString('utf8'))
    const db = app(q)
    csv += db.rows.join('')
    wire?.(db.wireSql)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(MISS)
  })
  servers.push(server)
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const addr = server.address()
  assert.ok(addr && typeof addr !== 'string')
  const execCalls: string[][] = []
  const source: ForkStatementJournalSpec = {
    kind: 'postgres',
    container: 'kovo-pgfork-app-a',
    dataDirectory: '/var/lib/postgresql/data',
    superuserRoles: ['postgres'],
  }
  const journals: ProveStatementJournal[] = [
    ...(attach.csvlog
      ? [
          {
            kind: 'cloned_server',
            source,
            run: fencedCsvlogRun(
              () => csv,
              argv => void execCalls.push(argv),
            ),
          } as const,
        ]
      : []),
    ...(tapLog === null ? [] : [{ kind: 'wire_tap', log: tapLog } as const]),
  ]
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `test-c2-w2a-${hits}-${Math.random().toString(36).slice(2)}`,
    targetOrigin: `http://127.0.0.1:${addr.port}`,
    personas: [],
    statementJournal:
      journals.length === 0
        ? { kind: 'unavailable', reason: 'test_no_lab_db' }
        : { kind: 'bound', journals: () => journals },
    onCounter: name => void counters.push(name),
    send: async (_persona, r, signal) => {
      const res = await fetch(r.url, { method: r.method, headers: r.headers, body: r.body, signal })
      return {
        status: res.status,
        headers: { 'content-type': res.headers.get('content-type') ?? '' },
        body: await res.text(),
      }
    },
  })
  const out = await host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script,
  })
  const probes = counters.filter(c => c === 'coding_prove.query_diff.statement_probe_sent').length
  const lab: Lab = { journals, hits: () => hits, probes }
  return { out, lab, counters, execCalls }
}

describe('C2-W2A M2: 1-request SQL Token-Containment over cloned statement journals (loopback, real kernel)', () => {
  it('the host breakout canary clears the kernel entropy floor around one placed quote', () => {
    const a = mintBreakoutCanaryValue('single_quote', false)
    const b = mintBreakoutCanaryValue('single_quote', false)
    assert.notEqual(a.value, b.value)
    assert.ok(a.kind === 'host_minted' && a.entropyBits >= 127)
    assert.equal(a.value.charAt(a.quoteOffset), "'")
    assert.equal(
      a.value.split("'").length - 1,
      2,
      "one placed quote, reopened by the host's own joint",
    )
  })

  for (const [name, app] of [
    ['simple csvlog statement', APPS.pg_interpolated],
    ['syntax-error ERROR row', APPS.pg_interpolated_syntax_error],
  ] as const)
    it(`vulnerable Postgres (${name}) confirms on the ONE statement probe`, async () => {
      const { out, lab, counters, execCalls } = await prove(app, { csvlog: true, tap: null })
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assertOneRequestRounds(lab)
      assert.ok(counters.includes('coding_prove.query_diff.statement_probe_sent'))
      assert.ok(
        counters.includes('coding_prove.query_diff.containment.confirmed'),
        counters.join(','),
      )
      assert.deepEqual(execCalls[0], [
        'exec',
        'kovo-pgfork-app-a',
        'cat',
        '/var/lib/postgresql/data/kovo-journal/kovo-statements.csv',
      ])
    })

  for (const [name, app] of [
    ['parameterized $1 (detail: parameters)', APPS.pg_parameterized],
    ['ORM-escaped literal', APPS.pg_orm_escaped],
  ] as const)
    it(`clean twin (${name}) never confirms (0 FP); the six-arm windows still run`, async () => {
      const { out, lab, counters } = await prove(app, { csvlog: true, tap: null })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(out.hint ?? '', /sql_containment -> baseline_is_bound_param/)
      assert.ok(
        lab.hits() > lab.probes * (SCRIPT_REQUESTS + 1),
        'the probe rejected, so the six-arm fallback ran',
      )
      assert.ok(counters.includes('coding_prove.query_diff.containment.baseline_is_bound_param'))
    })

  it('superuser Postgres: the cloned csvlog reads unattested and, with no tap, fails closed', async () => {
    const { out } = await prove(APPS.pg_superuser_interpolated, { csvlog: true, tap: null })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(out.hint ?? '', /sql_containment -> sensor_envelope_truncated/)
  })

  it('superuser Postgres: the same engine kovo-db-tap stands in for the unattested csvlog', async () => {
    const { out, lab } = await prove(APPS.pg_superuser_interpolated, {
      csvlog: true,
      tap: 'postgres',
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assertOneRequestRounds(lab)
    for (const round of ['round1', 'round2'])
      assert.equal(
        (out.receipt?.[round] as { queryEvidence?: string } | null)?.queryEvidence,
        'statement_journal',
        'the receipt names the journal the confirmation rests on',
      )
  })

  // KERNEL-AUDIT FP-11: a round with an engine nobody read never confirms in Tier 1, whatever the other engine shows.
  it('an unread Postgres journal beside a whole MySQL tap never confirms, breakout or not', async () => {
    const attach = { csvlog: true, tap: 'mysql' } as const
    const beside =
      (mysql: AppDb): AppDb =>
      q => ({ rows: APPS.pg_superuser_interpolated(q).rows, wireSql: mysql(q).wireSql })
    const vuln = await prove(beside(APPS.mysql_interpolated), attach)
    assert.equal(vuln.out.confirmed, false, JSON.stringify(vuln.out))
    assert.match(vuln.out.hint ?? '', /sql_containment -> sensor_record_unread/)
    // Clean MySQL twin: the unread engine's own breakout never counts, and the miss is never told as a clean read.
    const clean = await prove(beside(APPS.mysql_escaped), attach)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.match(clean.out.hint ?? '', /sql_containment -> sensor_record_unread/)
  })

  it('MySQL / MariaDB kovo-db-tap: an interpolated COM_QUERY confirms, a backslash-escaped one rejects', async () => {
    const vuln = await prove(APPS.mysql_interpolated, { csvlog: false, tap: 'mysql' })
    assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
    assertOneRequestRounds(vuln.lab)
    const clean = await prove(APPS.mysql_escaped, { csvlog: false, tap: 'mysql' })
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
    assert.match(clean.out.hint ?? '', /sql_containment -> /)
  })

  it('an unquoted canary is a subquery over two fresh numbers, joined to a non-empty base by its own operator', () => {
    for (const baseEmpty of [true, false]) {
      const v = mintBreakoutCanaryValue('unquoted', baseEmpty)
      assert.ok(v.kind === 'host_minted_unquoted' && v.entropyBits >= 127)
      assert.match(
        v.value,
        baseEmpty
          ? /^\(select\([1-9]\d{19}\)-[1-9]\d{19}\)$/
          : /^-\(select\([1-9]\d{19}\)-[1-9]\d{19}\)$/,
      )
      assert.equal(v.operatorOffset, baseEmpty ? 29 : 30)
      assert.equal(v.value.charAt(v.operatorOffset), '-')
    }
    const dq = mintBreakoutCanaryValue('double_quote', false)
    assert.ok(dq.kind === 'host_minted' && dq.value.charAt(dq.quoteOffset) === '"')
  })

  it('no statement journal attached: no probe is sent and the six-arm fallback alone decides', async () => {
    const { out, counters } = await prove(APPS.pg_interpolated, { csvlog: false, tap: null })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(!counters.includes('coding_prove.query_diff.statement_probe_sent'))
    assert.doesNotMatch(out.hint ?? '', /sql_containment/)
  })
})

const pgStatement = (sql: string) => ({
  rows: [pgRow({ message: `statement: ${sql}`, location: LOGGER })],
  wireSql: sql,
})
const UNQUOTED_APPS = {
  pg_numeric: q => pgStatement(`SELECT id, title FROM notes WHERE id = ${q}`),
  pg_parameterized: q => ({
    rows: [
      pgRow({
        message: 'execute S_1: SELECT id, title FROM notes WHERE id = $1',
        detail: `parameters: $1 = '${q}'`,
        location: 'exec_execute_message, postgres.c:2',
      }),
    ],
    wireSql: 'SELECT id, title FROM notes WHERE id = $1',
  }),
  pg_parse_int: q => pgStatement(`SELECT id, title FROM notes WHERE id = ${parseInt(q, 10)}`),
  /** Input filters that keep only characters no SQL predicate, `UNION` or subquery can be written in. */
  pg_digits_and_signs: q =>
    pgStatement(`SELECT id, title FROM notes WHERE id = ${q.replace(/[^0-9+-]/g, '')}`),
  pg_arithmetic: q =>
    pgStatement(`SELECT id, title FROM notes WHERE id = ${q.replace(/[^0-9+\-*/().]/g, '')}`),
  pg_filter_dsl: q => pgStatement(`SELECT id, title FROM notes WHERE (${q})`),
  mysql_numeric: q => ({ rows: [], wireSql: `SELECT id, title FROM notes WHERE id = ${q}` }),
} satisfies Record<string, AppDb>

const NUMERIC_PAIR = `
  const m = kovo.mint('booleanPair', { baseValue: '7', style: 'numeric' })
  for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
    await kovo.control(role, () => kovo.users.anon.fetch('/notes', { query: { q: v } }))
`
/** A `booleanOperands` round over `send`; `quote` frames the comparison the script writes itself. */
const operandScript = (send: string, base = "'7'", quote = '') => `
  const ops = kovo.mint('booleanOperands')
  const send = q => ${send}
  const arm = b => \`7${quote} AND ${quote}\${ops.a}${quote}=${quote}\${b}\`
  await kovo.control('baseline', () => send(${base}))
  await kovo.control('trueArm', () => send(arm(ops.bEqual)))
  await kovo.control('falseArm', () => send(arm(ops.bUnequal)))
`
const QUERY_SEND = "kovo.users.anon.fetch('/notes', { query: { q } })"
const JSON_SEND = "kovo.users.anon.fetch('/notes', { method: 'POST', json: { page: 1, q } })"
const FORM_SEND = "kovo.users.anon.fetch('/notes', { method: 'POST', form: { page: '1', q } })"
const PATH_SEND = "kovo.users.anon.fetch('/notes/' + encodeURIComponent(q))"
const HEADER_SEND = "kovo.users.anon.fetch('/notes', { headers: { 'x-note': q } })"
const PG = { csvlog: true, tap: null } as const

describe('unquoted canary: numeric slots and booleanOperands arms (loopback, real kernel)', () => {
  for (const [name, app, attach, script, status] of [
    ['Postgres booleanPair', UNQUOTED_APPS.pg_numeric, PG, NUMERIC_PAIR, 200],
    ['Postgres booleanPair on a 500', UNQUOTED_APPS.pg_numeric, PG, NUMERIC_PAIR, 500],
    [
      'MySQL booleanPair on a 404',
      UNQUOTED_APPS.mysql_numeric,
      { csvlog: false, tap: 'mysql' },
      NUMERIC_PAIR,
      404,
    ],
    ['booleanOperands query', UNQUOTED_APPS.pg_numeric, PG, operandScript(QUERY_SEND), 200],
    [
      'booleanOperands query on a 404',
      UNQUOTED_APPS.pg_numeric,
      PG,
      operandScript(QUERY_SEND),
      404,
    ],
    ['booleanOperands JSON string', UNQUOTED_APPS.pg_numeric, PG, operandScript(JSON_SEND), 200],
    [
      'booleanOperands JSON number',
      UNQUOTED_APPS.pg_numeric,
      PG,
      operandScript(JSON_SEND, '7'),
      500,
    ],
    ['booleanOperands form body', UNQUOTED_APPS.pg_numeric, PG, operandScript(FORM_SEND), 200],
    ['booleanOperands path segment', UNQUOTED_APPS.pg_numeric, PG, operandScript(PATH_SEND), 200],
    ['booleanOperands header', UNQUOTED_APPS.pg_numeric, PG, operandScript(HEADER_SEND), 200],
    [
      'booleanOperands quoted sink',
      APPS.pg_interpolated,
      PG,
      operandScript(QUERY_SEND, "'7'", "'"),
      200,
    ],
  ] as const)
    it(`${name} confirms on ONE statement probe`, async () => {
      const { out, lab } = await prove(app, attach, script, status)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assertOneRequestRounds(lab)
    })

  for (const [name, app] of [
    ['parameterized $1', UNQUOTED_APPS.pg_parameterized],
    ['parseInt', UNQUOTED_APPS.pg_parse_int],
    ['digits-and-signs filter', UNQUOTED_APPS.pg_digits_and_signs],
    ['arithmetic filter', UNQUOTED_APPS.pg_arithmetic],
    ['filter DSL', UNQUOTED_APPS.pg_filter_dsl],
    ['ORM-escaped literal', APPS.pg_orm_escaped],
  ] as const)
    for (const [arms, script] of [
      ['booleanPair', NUMERIC_PAIR],
      ['booleanOperands', operandScript(QUERY_SEND)],
      ['booleanOperands JSON', operandScript(JSON_SEND)],
    ] as const)
      it(`clean twin (${name}, ${arms}) never confirms (0 FP)`, async () => {
        const { out, counters } = await prove(app, PG, script)
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.ok(counters.includes('coding_prove.query_diff.statement_probe_sent'))
        assert.match(out.hint ?? '', /sql_containment -> /)
      })

  it('an operand whose baseline slot is itself a clause is never probed', async () => {
    const script = operandScript(QUERY_SEND, "'id=7'")
    const { counters } = await prove(UNQUOTED_APPS.pg_filter_dsl, PG, script)
    assert.ok(!counters.includes('coding_prove.query_diff.statement_probe_sent'))
  })
})
