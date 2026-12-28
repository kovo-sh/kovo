/**
 * Council 2 W0 sensor ports: per-kind sensor envelopes (one kind's truncation never poisons another kind), the
 * read-only `HostDbMutationWitness` port contract, and the shared lexical SQL tokenizer. Unmocked, pure, fast.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  readSensorFactEnvelope,
  signSensorFactEnvelope,
  type HostOrderClock,
  type HostOrderStamp,
  type OrderEpochId,
  type SensorEnvelopeTrust,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { lexSqlTokens, type SqlDialect, type SqlToken } from '../src/server/core/text/sql-tokens.ts'
import type {
  DbMutationCapture,
  HostDbMutationWitness,
  ProveDbMutationWitnessPort,
} from '../src/server/host-db-snapshot-log.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  LAB_PHYSICAL_SENSOR_KINDS,
  LabPhysicalSensorJournal,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'

const KEY = 'c2-w0-host-signing-key'
const HOST = { kind: 'host_observer' } as const

function fixedClock(epoch: string): HostOrderClock {
  const orderEpochId = epoch as OrderEpochId
  let ns = 1_000n
  return {
    orderEpochId,
    stamp: (): HostOrderStamp => ({ orderEpochId, monotonicNs: String((ns += 3n)) }),
  }
}

function journal(clock: HostOrderClock, budget = 64 * 1024): LabPhysicalSensorJournal {
  let now = 10_000
  return new LabPhysicalSensorJournal(budget, () => now++, clock)
}

function recordExec(sensors: LabPhysicalSensorJournal, secret: string): void {
  sensors.record(
    {
      kind: 'host_exec_observer',
      peer: HOST,
      pathConfinement: 'not_path_hook',
      canaryDigest: null,
    },
    { kind: 'bytes', bytes: Buffer.from(`/bin/k_${secret}`) },
  )
}

function recordDbCommand(sensors: LabPhysicalSensorJournal, i: number): void {
  sensors.record(
    {
      kind: 'db_wire_ast',
      peer: HOST,
      rawCommandCanaryDigests: [],
      requestCorrelationId: 'conn-1',
      normalizedAstSkeletonHash: 'a'.repeat(64),
      boundParamCount: 0,
    },
    { kind: 'bytes', bytes: Buffer.from(`SELECT ${i}`) },
  )
}

test('a truncated DB wire tap never poisons host_exec_observer; the truncated kind still fails closed', () => {
  for (const truncate of ['ring_eviction', 'sensor_gap'] as const) {
    const clock = fixedClock(`epoch-${truncate}`)
    const sensors = journal(clock, 2_000)
    const secret = 'x'.repeat(32)
    const seen = sensors.watchSecret(secret)
    const absent = sensors.watchSecret('y'.repeat(32))
    recordExec(sensors, secret)
    if (truncate === 'ring_eviction') for (let i = 0; i < 100; i++) recordDbCommand(sensors, i)
    else sensors.recordSensorGap(1, ['db_wire_ast'])

    assert.equal(sensors.status('db_wire_ast'), 'truncated', truncate)
    assert.equal(sensors.status('host_exec_observer'), 'complete', truncate)
    const exec = sensors.envelopeFor('host_exec_observer')
    assert.equal(exec.sensor, 'host_exec_observer')
    assert.equal(exec.status, 'complete')
    assert.deepEqual(
      exec.records.map(r => r.kind),
      ['host_exec_observer'],
    )
    assert.equal(sensors.silenceControl('host_exec_observer', seen).kind, 'observed')
    assert.deepEqual(sensors.silenceControl('host_exec_observer', absent), { kind: 'silent' })

    const db = sensors.envelopeFor('db_wire_ast')
    assert.equal(db.status, 'truncated')
    assert.ok(db.records.every(r => r.kind === 'db_wire_ast'))
    assert.deepEqual(sensors.silenceControl('db_wire_ast', absent), {
      kind: 'inconclusive',
      reason: 'truncated',
    })

    // Each kind admits on its own, carrying its own status through the signed envelope.
    const log = new HostFactLog({ signingKey: KEY, orderClock: clock })
    const statuses = LAB_PHYSICAL_SENSOR_KINDS.map(kind => {
      const read = log.admitSensorEnvelope(signSensorFactEnvelope(sensors.envelopeFor(kind), KEY))
      assert.equal(read.kind, 'admitted', kind)
      return read.kind === 'admitted' ? read.envelope.status : null
    })
    assert.deepEqual(
      LAB_PHYSICAL_SENSOR_KINDS.filter((_, i) => statuses[i] === 'truncated'),
      ['db_wire_ast'],
    )
  }
})

test('a per-kind envelope is sealed over its kind: a foreign-kind record or a relabeled kind rejects', () => {
  const clock = fixedClock('epoch-kind')
  const sensors = journal(clock)
  recordExec(sensors, 'z'.repeat(32))
  recordDbCommand(sensors, 1)
  const trust: SensorEnvelopeTrust = { kind: 'host_signed', signingKey: KEY }
  const exec = sensors.envelopeFor('host_exec_observer')
  const [dbRecord] = sensors.envelopeFor('db_wire_ast').records
  assert.ok(dbRecord)

  const smuggled = signSensorFactEnvelope({ ...exec, records: [...exec.records, dbRecord] }, KEY)
  assert.deepEqual(readSensorFactEnvelope(smuggled, clock.orderEpochId, trust), {
    kind: 'rejected',
    code: 'malformed_sensor_record',
  })

  const signed = signSensorFactEnvelope(sensors.envelopeFor('db_wire_ast'), KEY)
  const relabeled = { ...signed, envelope: { ...signed.envelope, sensor: 'host_exec_observer' } }
  assert.deepEqual(readSensorFactEnvelope(relabeled, clock.orderEpochId, trust), {
    kind: 'rejected',
    code: 'signature_mismatch',
  })
  assert.equal(readSensorFactEnvelope(signed, clock.orderEpochId, trust).kind, 'admitted')
})

test('every physical sensor kind is listed exactly once', () => {
  assert.equal(new Set(LAB_PHYSICAL_SENSOR_KINDS).size, LAB_PHYSICAL_SENSOR_KINDS.length)
  assert.deepEqual([...LAB_PHYSICAL_SENSOR_KINDS].sort(), [
    'db_wire_ast',
    'host_exec_observer',
    'net_sinkhole',
    'smtp_delivery',
    'vfs_access',
    'webhook_delivery',
  ])
})

/** A reader of the read-only witness: rows only from a whole capture that omits nothing and touches no ambient table. */
function creditableRows(witness: HostDbMutationWitness): number | 'fail_closed' {
  const capture: DbMutationCapture = witness.capture
  switch (capture.kind) {
    case 'complete': {
      const ambient = new Set(witness.ambientTables)
      if (capture.omittedTables.length > 0) return 'fail_closed'
      return capture.rows.some(r => ambient.has(r.table)) ? 'fail_closed' : capture.rows.length
    }
    case 'truncated':
    case 'refused':
      return 'fail_closed'
  }
}

test('HostDbMutationWitness: JSON round trip keeps every member; non-whole captures carry no rows', () => {
  const witness: HostDbMutationWitness = {
    witnessId: 'w-1',
    probeExchangeId: 'x-7',
    universe: { kind: 'fork', forkId: 'fork-9f2c' },
    stateIsolation: 'clean_s0_heap',
    attribution: 'sole_client_fork',
    catalogDigest: 'c'.repeat(64),
    ownershipDigest: 'o'.repeat(64),
    ambientTables: ['sessions'],
    capture: {
      kind: 'complete',
      rows: [
        {
          table: 'members',
          pk: '7',
          mutation: 'updated',
          beforeOwner: { kind: 'owned', principal: 'victim_a', tenant: 't1' },
          afterOwner: { kind: 'owned', principal: 'victim_a', tenant: 't1' },
          changedCells: [
            {
              column: 'role',
              valueClass: 'enum',
              before: { kind: 'text', spelling: 'viewer' },
              after: { kind: 'text', spelling: 'admin' },
            },
          ],
        },
      ],
      omittedTables: [],
    },
    hostSignature: 'f'.repeat(64),
  }
  const replayed = JSON.parse(JSON.stringify(witness)) as HostDbMutationWitness
  assert.deepEqual(replayed, witness)
  assert.equal(creditableRows(replayed), 1)

  const variants: HostDbMutationWitness[] = [
    { ...witness, capture: { kind: 'truncated', cause: 'row_ceiling' } },
    { ...witness, capture: { kind: 'refused', reason: 'catalog_unreadable' } },
    {
      ...witness,
      capture: {
        kind: 'complete',
        rows: [],
        omittedTables: [{ table: 'audit', reason: 'no_primary_key' }],
      },
    },
    { ...witness, ambientTables: ['members'] },
  ]
  for (const variant of variants) {
    assert.equal(creditableRows(variant), 'fail_closed', JSON.stringify(variant.capture))
    if (variant.capture.kind !== 'complete') assert.equal('rows' in variant.capture, false)
  }

  const port: ProveDbMutationWitnessPort = {
    kind: 'bound',
    witnessOf: id => (id === witness.probeExchangeId ? witness : null),
  }
  assert.equal(port.kind === 'bound' && port.witnessOf('x-unknown'), null)
})

const lexed = (sql: string, dialect: SqlDialect): readonly SqlToken[] => {
  const result = lexSqlTokens(sql, dialect)
  assert.equal(result.kind, 'lexed', `${dialect}: ${sql}`)
  return result.kind === 'lexed' ? result.tokens : []
}
const kinds = (sql: string, dialect: SqlDialect): string[] =>
  lexed(sql, dialect).map(t => (t.kind === 'word' || t.kind === 'operator' ? t.text : t.kind))
const bodies = (sql: string, dialect: SqlDialect): string[] =>
  lexed(sql, dialect).flatMap(t =>
    t.kind === 'string_literal' || t.kind === 'quoted_identifier'
      ? [sql.slice(t.body.start, t.body.end)]
      : [],
  )

test('sql tokens: doubled and backslash-escaped quotes stay inside one literal body', () => {
  for (const dialect of ['postgres', 'mysql'] as const) {
    const sql = "SELECT 'it''s' FROM t"
    assert.deepEqual(kinds(sql, dialect), ['select', 'string_literal', 'from', 't'])
    assert.deepEqual(bodies(sql, dialect), ["it''s"])
  }
  const escaped = "SELECT E'a\\'b' AS v"
  assert.deepEqual(kinds(escaped, 'postgres'), ['select', 'string_literal', 'as', 'v'])
  const [, literal] = lexed(escaped, 'postgres')
  assert.ok(literal?.kind === 'string_literal' && literal.delimiter === 'escape_single')
  assert.equal(literal.start, escaped.indexOf("E'"))
  assert.equal(escaped.slice(literal.body.start, literal.body.end), "a\\'b")
  // An even backslash run before the quote reads one way under both server settings.
  assert.deepEqual(bodies("SELECT 'a\\\\' x", 'postgres'), ['a\\\\'])
})

test('sql tokens: a reading that depends on server settings, or an unterminated token, is unreadable', () => {
  const cases: readonly [string, SqlDialect, string][] = [
    ["SELECT 'a\\' x", 'postgres', 'ambiguous_backslash'],
    ['SELECT "a\\" x', 'mysql', 'ambiguous_backslash'],
    ["SELECT 'open", 'postgres', 'unterminated'],
    ['SELECT `open', 'mysql', 'unterminated'],
    ['SELECT /* open', 'postgres', 'unterminated'],
    ['SELECT /* a /* b */', 'postgres', 'unterminated'],
    ['SELECT $body$ open', 'postgres', 'unterminated'],
    ['SELECT $abc', 'postgres', 'malformed_dollar_tag'],
  ]
  for (const [sql, dialect, reason] of cases)
    assert.deepEqual(
      lexSqlTokens(sql, dialect),
      { kind: 'unreadable', reason },
      `${dialect}: ${sql}`,
    )
})

test('sql tokens: line and block comments per dialect, MySQL executable comments stay statement text', () => {
  assert.deepEqual(kinds('SELECT 1 -- note\nFROM t', 'postgres'), [
    'select',
    'numeric_literal',
    'comment',
    'from',
    't',
  ])
  // MySQL needs a space after `--`; without it the dashes are operators.
  assert.deepEqual(kinds('SELECT 1 --1', 'mysql'), [
    'select',
    'numeric_literal',
    '-',
    '-',
    'numeric_literal',
  ])
  assert.deepEqual(kinds('SELECT 1 # note', 'mysql'), ['select', 'numeric_literal', 'comment'])
  assert.deepEqual(kinds('SELECT 1 # x', 'postgres'), ['select', 'numeric_literal', '#', 'x'])
  // Postgres nests block comments; MySQL ends at the first close.
  assert.deepEqual(kinds('SELECT /* a /* b */ c */ 1', 'postgres'), [
    'select',
    'comment',
    'numeric_literal',
  ])
  assert.deepEqual(kinds('SELECT /* a /* b */ c */ 1', 'mysql'), [
    'select',
    'comment',
    'c',
    '*',
    '/',
    'numeric_literal',
  ])
  assert.deepEqual(kinds('SELECT /*! STRAIGHT_JOIN */ 1', 'mysql'), [
    'select',
    'executable_comment_open',
    'straight_join',
    '*',
    '/',
    'numeric_literal',
  ])
})

test('sql tokens: dollar quoting, multi-dialect identifiers, placeholders and numbers', () => {
  const dollar = "SELECT $fn$ it's $$ inside $fn$, $$plain$$"
  assert.deepEqual(kinds(dollar, 'postgres'), ['select', 'string_literal', ',', 'string_literal'])
  assert.deepEqual(bodies(dollar, 'postgres'), [" it's $$ inside ", 'plain'])

  assert.deepEqual(kinds('SELECT "Col" FROM "T"', 'postgres'), [
    'select',
    'quoted_identifier',
    'from',
    'quoted_identifier',
  ])
  assert.deepEqual(kinds('SELECT "Col" FROM `T`', 'mysql'), [
    'select',
    'string_literal',
    'from',
    'quoted_identifier',
  ])
  assert.deepEqual(bodies('SELECT `a``b` FROM t', 'mysql'), ['a``b'])

  const pgParams = lexed('WHERE a = $1 AND b = $12', 'postgres').filter(
    t => t.kind === 'bound_param',
  )
  assert.deepEqual(
    pgParams.map(t => t.placeholder),
    [
      { kind: 'numbered', text: '$1' },
      { kind: 'numbered', text: '$12' },
    ],
  )
  const myParams = lexed('WHERE a = ? AND b = ?', 'mysql').filter(t => t.kind === 'bound_param')
  assert.deepEqual(
    myParams.map(t => t.placeholder),
    [{ kind: 'positional' }, { kind: 'positional' }],
  )
  // `?` is an operator in Postgres (jsonb), never a placeholder.
  assert.deepEqual(kinds('a ? b', 'postgres'), ['a', '?', 'b'])

  const numbers = '0x1F 1.5e-3 .5 7'
  assert.deepEqual(
    lexed(numbers, 'postgres').map(t => numbers.slice(t.start, t.end)),
    ['0x1F', '1.5e-3', '.5', '7'],
  )
  assert.ok(lexed(numbers, 'postgres').every(t => t.kind === 'numeric_literal'))
})

test('sql tokens: spans locate a value inside one literal body, or crossing out of it', () => {
  const canary = 'kv7canary'
  const containedIn = (sql: string): 'inside_literal' | 'crosses_delimiter' | 'absent' => {
    const at = sql.indexOf(canary)
    if (at < 0) return 'absent'
    const end = at + canary.length
    const host = lexed(sql, 'postgres').find(t => t.start <= at && at < t.end)
    if (host?.kind === 'string_literal' && host.body.start <= at && end <= host.body.end)
      return 'inside_literal'
    return 'crosses_delimiter'
  }
  assert.equal(containedIn(`SELECT * FROM t WHERE q = '${canary}'`), 'inside_literal')
  assert.equal(containedIn(`SELECT * FROM t WHERE q = 'a''${canary}'`), 'inside_literal')
  assert.equal(containedIn(`SELECT * FROM t WHERE q = 'a' ${canary}`), 'crosses_delimiter')
  assert.equal(
    containedIn(`SELECT * FROM t WHERE q = '${canary.slice(0, 3)}'${canary.slice(3)}`),
    'absent',
  )
  const spans = lexed("SELECT 'a' , b", 'postgres').map(t => [t.start, t.end])
  assert.deepEqual(spans, [
    [0, 6],
    [7, 10],
    [11, 12],
    [13, 14],
  ])
})

test('sql tokens: SQLite quoting, blobs, comments and bound parameters', () => {
  assert.deepEqual(kinds('SELECT "a", [b c], `d` FROM t', 'sqlite'), [
    ...['select', 'ambiguous_double_quoted', ',', 'quoted_identifier', ','],
    ...['quoted_identifier', 'from', 't'],
  ])
  assert.deepEqual(bodies("SELECT 'it''s', 'c:\\', x'0aFF'", 'sqlite'), ["it''s", 'c:\\', '0aFF'])
  const params = 'SELECT ?, ?12, :a, @b, $c'
  assert.deepEqual(
    lexed(params, 'sqlite').flatMap(t => (t.kind === 'bound_param' ? [t.placeholder] : [])),
    [
      { kind: 'positional' },
      { kind: 'numbered', text: '?12' },
      { kind: 'named', text: ':a' },
      { kind: 'named', text: '@b' },
      { kind: 'named', text: '$c' },
    ],
  )
  // `--` needs no space, a line comment ends at `\n` alone, block comments never nest, `#` and `E'` mean nothing.
  assert.deepEqual(kinds('1 --x\r2\n3', 'sqlite'), [
    'numeric_literal',
    'comment',
    'numeric_literal',
  ])
  assert.deepEqual(kinds("/* a /* b */ e'x' # y", 'sqlite'), [
    ...['comment', 'e', 'string_literal', '#', 'y'],
  ])
  for (const [sql, reason] of [
    ["SELECT 'open", 'unterminated'],
    ['SELECT "open', 'unterminated'],
    ['SELECT [open', 'unterminated'],
    ["SELECT x'0g'", 'malformed_blob'],
    ["SELECT x'0'", 'malformed_blob'],
    ['SELECT $a(b)', 'ambiguous_variable'],
    ['SELECT $a::b', 'ambiguous_variable'],
  ] as const)
    assert.deepEqual(lexSqlTokens(sql, 'sqlite'), { kind: 'unreadable', reason }, sql)
})
