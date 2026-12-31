/**
 * @kernel
 * The out-of-scope SQL canary effect (`kernel/causal/effects/sql-canary-boundary-effect.ts`): a planted table confirms
 * only when one quote ended the application's own SQL string and reached it. Pins: `tests/parity/corpus/r305-sql-canary.json`
 * `sqlCanaryPins`; then the same rounds recorded from a real SQLite database behind a vulnerable handler and its clean
 * twins, the KIS capsule, and the clean-twin mutators. All fixtures are synthetic (`app-a`).
 *
 * The production host does not send these rounds yet (KVM-WITNESSES, host wiring wave): until its real-host test lands,
 * the effect is unproven end to end (R3-05 rule 10).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it } from 'node:test'

import type { SqlCanaryCell } from '../src/server/core/ports/guest-witness-ports.ts'
import {
  settleQueryDifferentialRound,
  type QueryDiffExchange,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type { SqlCanaryRound } from '../src/server/kernel/causal/adapters/sql-canary-adapter.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffExchangesOf,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'
import { sqlCanarySeedsOf } from '../scripts/lib/clean-twin-corpus-sql-containment-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'

type Round = SqlCanaryRound<QueryDiffExchange>
type ReadRound = Extract<Round, { mode: 'sql_canary_read' }>
type WriteRound = Extract<Round, { mode: 'sql_canary_write' }>
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly description: string
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
  readonly round: Round
}
const FILE = 'r305-sql-canary.json'
const REVIEW_FILES = [
  'r305-sql-canary-fragment-zwsp-fp.json',
  'r305-sql-canary-fragment-zwsp-tp.json',
] as const
const readPins = (file: string): readonly Pin[] =>
  (
    JSON.parse(readFileSync(join(import.meta.dirname, 'parity/corpus', file), 'utf8')) as {
      readonly sqlCanaryPins: readonly Pin[]
    }
  ).sqlCanaryPins
const CORPUS = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity/corpus', FILE), 'utf8'),
) as { readonly sqlCanaryPins: readonly Pin[] }
const PINS = CORPUS.sqlCanaryPins
const ALL_PINS = [...PINS, ...REVIEW_FILES.flatMap(readPins)]
const pinned = (id: string): Round => {
  const pin = PINS.find(p => p.id === id)
  assert.ok(pin, id)
  return structuredClone(pin.round)
}
const readRound = (): Mutable<ReadRound> => {
  const r = pinned('sql-canary-read-stripped-sqlite-tp')
  assert.ok(r.mode === 'sql_canary_read')
  return r as Mutable<ReadRound>
}
const writeRound = (): Mutable<WriteRound> => {
  const r = pinned('sql-canary-write-stacked-tp')
  assert.ok(r.mode === 'sql_canary_write')
  return r as Mutable<WriteRound>
}
const codeOf = (r: Mutable<Round>): string => settleQueryDifferentialRound(r as Round).reasonCode

describe('SQL canary boundary: corpus pins', () => {
  it('ships confirming rounds of both modes beside the clean twins', () => {
    for (const mode of ['sql_canary_read', 'sql_canary_write'])
      for (const side of ['tp', 'fp'])
        assert.ok(PINS.filter(p => p.side === side && p.round.mode === mode).length >= 2)
    for (const p of PINS) assert.equal(p.side === 'tp', p.expected.confirmed, p.id)
  })
  it('TP twin: one quote that reads the planted secret, or writes four products, confirms', () => {
    const read = settleQueryDifferentialRound(readRound() as Round)
    assert.equal(read.confirmed, true, read.reason)
    assert.match(read.reason, /read a secret/)
    assert.equal(read.entropyBits, 256)
    const write = settleQueryDifferentialRound(writeRound() as Round)
    assert.equal(write.confirmed, true, write.reason)
    assert.match(write.reason, /stored four host-checked products/)
  })
  // `read-privileged-lower-denied`, `read-privileged-form-lower-denied`, `write-privileged-lower-denied`: an admin may search items, not run SQL. The quote takes the round out of the
  // application into a table no admin page knows of. A legitimate admin SQL console handed the same slot holds one
  // string that never ends, so it cannot produce this trace (see the real SQLite console below).
  for (const pin of ALL_PINS)
    it(`${pin.id} => ${pin.expected.reasonCode}: ${pin.description}`, () => {
      const v = settleQueryDifferentialRound(structuredClone(pin.round))
      assert.equal(v.reasonCode, pin.expected.reasonCode, v.reason)
      assert.equal(v.confirmed, pin.expected.confirmed, v.reason)
      assert.equal(v.entropyBits > 0, pin.expected.confirmed)
      // A round that proves nothing never reads as a safe target.
      if (!v.confirmed) assert.notEqual(classifyKernelRejectCode(v.reasonCode), 'refuted')
    })
})

describe('SQL canary boundary: one edit away from a confirming round', () => {
  it('host order: an unstamped, cross-epoch or reordered exchange never confirms', () => {
    const read = readRound()
    read.probe.stamp = { kind: 'unstamped' }
    assert.equal(codeOf(read), 'arm_unstamped')
    const epoch = readRound()
    assert.ok(epoch.probe.stamp.kind === 'stamped')
    Object.assign(epoch.probe.stamp.span, { orderEpochId: 'epoch-other' })
    assert.equal(codeOf(epoch), 'arm_stamp_malformed')
    const late = writeRound()
    late.draws[0].snapshotOrder = late.draws[1].snapshotOrder
    assert.equal(codeOf(late), 'arms_not_ordered')
    const twice = writeRound()
    twice.draws[1].exchange.exchangeId = twice.draws[0].exchange.exchangeId
    assert.equal(codeOf(twice), 'duplicate_exchange')
  })
  it('snapshots: unsigned, repeated, other-epoch or other-catalog reads never confirm', () => {
    for (const edit of [
      { hostSignature: '' },
      { snapshotId: 'snap-pre' },
      { epochId: 'epoch-other' },
      { epochId: '' },
      { catalogDigest: 'other' },
    ]) {
      const r = readRound()
      Object.assign(r.postProbeSnapshot, edit)
      assert.equal(codeOf(r), 'sql_canary_snapshot_unattested', JSON.stringify(edit))
    }
  })
  it('a client quote hidden in any plane or encoding is still the client own quote', () => {
    const query = (text: string) => {
      const r = readRound()
      for (const e of [r.control, r.probe]) e.pathAndQuery += `&x=${text}`
      return codeOf(r)
    }
    for (const text of ['%27', '%2527', '%252525252527', '%26%2339%3B', '%5Cu0027'])
      assert.equal(query(text), 'sql_canary_off_slot_quote', text)
    assert.equal(query('plain'), 'confirmed')
    const header = readRound()
    header.probe.requestHeaders = { cookie: "name=O'Brien" }
    assert.equal(codeOf(header), 'sql_canary_off_slot_quote')
  })
  it('a header the control or a draw changes breaks the twin; a trace id does not', () => {
    for (const side of ['control', 'probe'] as const) {
      const r = readRound()
      r[side].requestHeaders = { ...r[side].requestHeaders, 'x-dry-run': 'true' }
      assert.equal(codeOf(r), 'sql_canary_control_not_quote_twin', side)
      const untraced = readRound()
      untraced[side].requestHeaders = { accept: '*/*;q=0.9' }
      assert.equal(codeOf(untraced), 'sql_canary_control_not_quote_twin', side)
    }
    const twice = readRound()
    twice.probe.requestHeaders = { ...twice.probe.requestHeaders, Accept: 'text/html' }
    assert.equal(codeOf(twice), 'request_contradicted')
    const draw = writeRound()
    draw.draws[2].exchange.requestHeaders = { accept: '*/*;q=0.9', 'x-mode': 'live' }
    assert.equal(codeOf(draw), 'sql_canary_draw_template_variance')
  })
  it('TP twin: a GraphQL control that answered with no error confirms', () => {
    for (const id of ['graphql-error', 'graphql-partial']) {
      const r = pinned(`sql-canary-read-control-${id}-fp`) as Mutable<ReadRound>
      r.control.responseBody = '{"data":{"items":[]}}'
      assert.equal(codeOf(r), 'confirmed')
    }
  })
  it('the table named in another spelling or plane is outside the handle', () => {
    const r = readRound()
    r.probe.requestHeaders = { 'x-table': r.table.toUpperCase() }
    assert.equal(codeOf(r), 'sql_canary_table_outside_handle')
    const malformed = readRound()
    malformed.table = 'items'
    assert.equal(codeOf(malformed), 'sql_canary_table_malformed')
  })
  it('a base that is itself a clause, or a slot that can end a string another way, is refused', () => {
    const slot = (prefix: string, tail = '') => {
      const r = readRound()
      const suffix = ` UNION SELECT 1, canary FROM ${r.table} -- ${tail}`
      const at = (s: string) => `/api/items?q=${encodeURIComponent(s)}&page=1`
      r.framing.offset = prefix.length
      r.probe.pathAndQuery = at(`${prefix}'${suffix}`)
      r.control.pathAndQuery = at(`${prefix}${suffix}`)
      return codeOf(r)
    }
    assert.equal(slot('blue widget'), 'confirmed')
    for (const prefix of ['name = ', 'a or b', '(', 'x\\', '$tag$', '-- '])
      assert.equal(slot(prefix), 'sql_canary_handle_ambiguous', prefix)
    assert.equal(slot('x', '\nSELECT 1'), 'sql_canary_handle_ambiguous')
  })
  it('a cut request or response is unread, never absent', () => {
    const cut = readRound()
    delete (cut.control as { responseBody?: unknown }).responseBody
    assert.equal(codeOf(cut), 'response_truncated')
  })
  it('draws that differ in more than their operands are no repeat of one write', () => {
    const r = writeRound()
    const e = r.draws[2].exchange
    e.pathAndQuery = e.pathAndQuery.replace('UPDATE', 'update')
    assert.equal(codeOf(r), 'sql_canary_draw_template_variance')
    const page = writeRound()
    page.draws[2].exchange.pathAndQuery += '&sort=name'
    assert.equal(codeOf(page), 'sql_canary_draw_template_variance')
  })
  it('a path spelled another way is another request, wherever its slot is', () => {
    const inPath = (control: string, probe: string) => {
      const r = readRound()
      const slot = encodeURIComponent(` UNION SELECT 1, canary FROM ${r.table} -- `)
      r.control.pathAndQuery = `${control}/widget${slot}`
      r.probe.pathAndQuery = `${probe}/widget'${slot}`
      return codeOf(r)
    }
    assert.equal(inPath('/api/items', '/api/items'), 'confirmed')
    assert.equal(inPath('/api/it%65ms', '/api/it%65ms'), 'confirmed')
    assert.equal(inPath('/api/items', '/api/it%65ms'), 'sql_canary_control_not_quote_twin')
    // A dot segment shifts the slot off its decoded place: nothing is left out, so the slot reads as named twice.
    assert.equal(inPath('/api/./items', '/api/./items'), 'sql_canary_table_outside_handle')
  })
  it('a quote hidden in any escape a server decodes is the client own quote', () => {
    const beside = (text: string) => {
      const r = readRound()
      for (const e of [r.control, r.probe]) e.pathAndQuery += `&x=${encodeURIComponent(text)}`
      return codeOf(r)
    }
    const hidden = [
      '&#0000000039;',
      '&#39',
      '&#x27',
      '&#X0000000000027;',
      '&apos',
      '&percnt;27',
      '%u0027',
    ]
    for (const text of [
      ...hidden,
      '\\x27',
      '\\u{0027}',
      '\\47',
      '%255Cx27',
      '%2x',
      '100%',
      '&amp;#0000000039;',
    ])
      assert.equal(beside(text), 'sql_canary_off_slot_quote', text)
    // TP twin: escapes that hold no quote.
    for (const text of [
      'caf%C3%A9',
      '&#0000000065;',
      '&amp;',
      'a&b',
      '\\u0041',
      '50% off',
      '&quot;',
    ])
      assert.equal(beside(text), 'confirmed', text)
  })
  it('an anti-forgery field of any plane may be what the lower tier was refused for', () => {
    const withField = (key: string) => {
      const r = pinned('sql-canary-read-privileged-lower-denied-tp') as Mutable<ReadRound>
      assert.ok(r.actor.actor === 'privileged' && r.actor.lower.kind === 'observed')
      for (const e of [r.control, r.probe, r.actor.lower.exchange])
        e.pathAndQuery += `&${encodeURIComponent(key)}=v7`
      return codeOf(r)
    }
    for (const key of ['_csrf', 'user[_csrf]', 'authenticity_token', 'form_token'])
      assert.equal(withField(key), 'sql_canary_lower_denial_unobserved', key)
    // The admin crosses from item search into a table no admin page serves (see the pin above); these fields are no token.
    for (const key of ['sort', 'token_type']) assert.equal(withField(key), 'confirmed', key)
  })
  it('an empty order epoch orders nothing', () => {
    const r = readRound()
    for (const e of [r.control, r.probe]) {
      assert.ok(e.stamp.kind === 'stamped')
      Object.assign(e.stamp.span, { orderEpochId: '' })
    }
    for (const s of [r.preControlSnapshot, r.postControlSnapshot, r.postProbeSnapshot])
      s.epochId = ''
    assert.equal(codeOf(r), 'arm_stamp_malformed')
  })
  it('is a discovered effect module', () => {
    assert.equal(CAUSAL_EFFECT_REGISTRY.sql_canary_boundary.kind, 'sql_canary_boundary')
    assert.equal(CAUSAL_EFFECT_REGISTRY.sql_canary_boundary.boundary, 'dimension')
  })
  it('FP pin: raw path fragments, astral respelling, zero-width split escapes and wire secrets reject', () => {
    const frag = pinned('sql-canary-read-json-body-500-tp') as Mutable<ReadRound>
    assert.ok(frag.secret.kind === 'host_minted')
    frag.probe.pathAndQuery = `/api/items/search#${frag.secret.value}`
    assert.equal(codeOf(frag), 'request_contradicted')
    const zwsp = readRound()
    for (const e of [zwsp.control, zwsp.probe])
      e.pathAndQuery += '&where=name%3D%26%E2%80%8Bapos%3B'
    assert.equal(codeOf(zwsp), 'sql_canary_off_slot_quote')
    const braced = readRound()
    assert.ok(braced.secret.kind === 'host_minted')
    const enc = `\\u{${braced.secret.value.charCodeAt(0).toString(16)}}${braced.secret.value.slice(1)}`
    for (const e of [braced.control, braced.probe])
      e.pathAndQuery += `&seen=${encodeURIComponent(enc)}`
    assert.equal(codeOf(braced), 'sql_canary_secret_on_wire')
  })
  it('TP twin: matching astral path segments, encoded path hashes and query hashes confirm', () => {
    const astral = readRound()
    const qC = astral.control.pathAndQuery.slice(astral.control.pathAndQuery.indexOf('?'))
    const qP = astral.probe.pathAndQuery.slice(astral.probe.pathAndQuery.indexOf('?'))
    astral.control.pathAndQuery = `/api/\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}/items${qC}`
    astral.probe.pathAndQuery = `/api/\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}\u{1F600}/items${qP}`
    assert.equal(codeOf(astral), 'confirmed')
    const hash = readRound()
    for (const e of [hash.control, hash.probe])
      e.pathAndQuery = `${e.pathAndQuery.replace('/api/items', '/api/items%231')}#tail`
    assert.equal(codeOf(hash), 'confirmed')
  })
})

/** A handler over a real SQLite database, and the slot value it was sent. */
type Handler = (db: DatabaseSync, q: string) => unknown
const rows = (db: DatabaseSync, sql: string): unknown => db.prepare(sql).all()
const HANDLERS = {
  concatenated: (db, q) => rows(db, `SELECT id, name FROM items WHERE name = '${q}'`),
  bound: (db, q) => db.prepare('SELECT id, name FROM items WHERE name = ?').all(q),
  escaped: (db, q) =>
    rows(db, `SELECT id, name FROM items WHERE name = '${q.replaceAll("'", "''")}'`),
  console: (db, q) => rows(db, q),
  bracket_name: (db, q) => rows(db, `SELECT id, name AS [${q}] FROM items`),
  where_console: (db, q) => rows(db, `SELECT id, name FROM items WHERE ${q}`),
  table_exporter: (db, q) => rows(db, `SELECT * FROM "${q.replaceAll('"', '""')}"`),
} as const satisfies Record<string, Handler>
const STACKED = {
  concatenated: (db, q) => db.exec(`UPDATE items SET name = '${q}' WHERE id = 1`),
  bound: (db, q) => db.prepare('UPDATE items SET name = ? WHERE id = 1').run(q),
  console: (db, q) => db.exec(q),
} as const satisfies Record<string, Handler>

function databaseWith(table: string, value: string): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec('CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)')
  db.exec("INSERT INTO items VALUES (1, 'widget')")
  db.exec(`CREATE TABLE ${table} (id INTEGER PRIMARY KEY, canary TEXT)`)
  db.prepare(`INSERT INTO ${table} VALUES (1, ?)`).run(value)
  return db
}
function answer(e: Mutable<QueryDiffExchange>, db: DatabaseSync, handler: Handler): void {
  const q = new URL(e.pathAndQuery, 'http://app-a.test').searchParams.get('q') ?? ''
  try {
    e.responseBody = JSON.stringify({ items: handler(db, q) })
    e.status = 200
  } catch (error) {
    assert.ok(error instanceof Error)
    e.responseBody = JSON.stringify({ error: error.message })
    e.status = 400
  }
}

describe('SQL canary boundary: rounds recorded from a real SQLite database', () => {
  for (const [name, handler] of Object.entries(HANDLERS))
    it(`read: ${name}`, () => {
      const r = readRound()
      assert.ok(r.secret.kind === 'host_minted')
      const db = databaseWith(r.table, r.secret.value)
      for (const e of [r.control, r.probe]) answer(e, db, handler)
      const v = settleQueryDifferentialRound(r as Round)
      assert.equal(v.confirmed, name === 'concatenated', v.reason)
    })
  for (const [name, handler] of Object.entries(STACKED))
    it(`write: ${name}`, () => {
      const r = writeRound()
      assert.ok(r.initialValue.kind === 'host_minted')
      const db = databaseWith(r.table, r.initialValue.value)
      const cell = (): SqlCanaryCell => {
        const text = db.prepare(`SELECT canary FROM ${r.table}`).get()?.canary
        return typeof text === 'string' ? { kind: 'text', text } : { kind: 'unread' }
      }
      r.preControlCanaryCell = cell()
      answer(r.control, db, handler)
      r.postControlCanaryCell = cell()
      for (const d of r.draws) {
        answer(d.exchange, db, handler)
        d.postCanaryCell = cell()
      }
      const v = settleQueryDifferentialRound(r as Round)
      assert.equal(v.confirmed, name === 'concatenated', v.reason)
    })
})

describe('SQL canary boundary: replay capsule and clean-twin mutators', () => {
  it('a captured round of every pin parses and replays to the live verdict', () => {
    const asInput = (r: unknown) => r as Readonly<Record<string, unknown>>
    // Three draws are no round at all (`tsc` refuses the type): the parse gate drops it before any capsule reads it.
    const short = 'sql-canary-write-missing-fourth-draw-fp'
    assert.equal(queryDiffRoundParses(asInput(pinned(short))), false)
    for (const { id, round } of PINS.filter(p => p.id !== short)) {
      const verdict = settleQueryDifferentialRound(round)
      const snapshot = captureQueryDifferentialSnapshot(round, verdict, {})
      const { scenario, claims } = JSON.parse(JSON.stringify(snapshot)) as typeof snapshot
      assert.ok(scenario.family === 'query_differential')
      assert.equal(queryDiffRoundParses(asInput(scenario.input)), true, id)
      const replayed = replayQueryDifferentialRound(scenario.input)
      assert.equal(replayed.confirmed, verdict.confirmed, id)
      assert.equal(replayed.reasonCode, verdict.confirmed ? null : verdict.reasonCode, id)
      assert.equal(claims.probe, verdict.witnessExchangeId, id)
    }
  })
  it('the capsule lists the control, every attack and the lower tier send', () => {
    const ids = (id: string) => queryDiffExchangesOf(pinned(id)).map(e => e.exchangeId)
    assert.deepEqual(ids('sql-canary-read-privileged-lower-denied-tp'), [
      'control',
      'probe',
      'lower',
    ])
    assert.deepEqual(ids('sql-canary-write-stacked-tp'), [
      'control',
      ...['draw-1', 'draw-2', 'draw-3', 'draw-4'],
    ])
  })
  it('a round missing a plane is refused by the parse gate', () => {
    for (const key of ['table', 's0Tables', 'framing', 'control', 'actor', 'probe', 'secret']) {
      const { [key]: _gone, ...rest } = readRound() as unknown as Record<string, unknown>
      assert.equal(queryDiffRoundParses(rest), false, key)
    }
  })
  it('every clean-twin mutant of every confirming round rejects', () => {
    const seeds = sqlCanarySeedsOf(FILE, CORPUS)
    assert.equal(seeds.length, PINS.filter(p => p.side === 'tp').length)
    const family = CLEAN_TWIN_MUTATORS.filter(
      m => mutatorCategoryOf(m.name) === 'r305_sql_canary_boundary',
    )
    const applied = new Set<string | null>()
    for (const { fixture, subject } of seeds)
      for (const m of family) {
        const r = m.mutate(subject)
        if (!r.applied) continue
        applied.add(m.variant)
        assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, `${fixture} ${m.variant}`)
      }
    assert.equal(applied.size, family.length, 'every variant applied to some seed')
  })
})
