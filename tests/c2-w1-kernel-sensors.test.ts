/**
 * @kernel
 * Council 2 Wave 1 (`c2-w1-kernel-sensors`, R3-05): the two pure kernel sensor oracles.
 *   - SQL Token-Containment Law (`kernel/causal/effects/sql-containment.ts`, settled through
 *     `settleQueryDifferentialRound`'s `sql_containment` round): corpus pins
 *     (`tests/parity/corpus/r305-c2-w1-sql-escaped-literal-and-orm-fp.json` `sqlContainmentPins`) confirm the plain,
 *     LIKE-wrapped and MySQL 1-request breakouts and reject escaped literals, bound params, split-word / conditional ORM
 *     queries, comment-held terms, DSL slots, user-supplied opening quotes, non-client csvlog sites, adjacent-literal
 *     concatenation, CSRF 403s, cross-talk and truncated journals;
 *   - VFS inode file-boundary sensor (`kernel/support/file-boundary-vfs-sensor.ts` via `evaluateFileBoundaryOracle`):
 *     corpus pins (`r305-c2-w1-file-boundary-open-then-403-and-basename-fp.json` `fileBoundaryVfsPins`) confirm a blind
 *     2xx read on the exact planted inode and an inode-bound out-of-root write, and reject open-then-403, `O_PATH`,
 *     `path.basename` in-root files, foreign `s_dev`, control-window / concurrent touchers and short captures;
 *   - inline adversarial variants beyond the pins. All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { mapQueryDiffExchanges } from '../src/server/verify/replay/kis-capsule-arms.ts'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import {
  captureQueryDifferentialSnapshot,
  queryDiffExchangesOf,
  queryDiffRoundParses,
  replayQueryDifferentialRound,
} from '../src/server/verify/replay/kis-query-differential-capsule.ts'

const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
type Rec = Record<string, unknown>
interface SidedPin<E> {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly description: string
  readonly expected: E
}
interface SqlPin extends SidedPin<{ readonly confirmed: boolean; readonly reasonCode: string }> {
  readonly round: SqlContainmentRound
}
interface FbPin extends SidedPin<{
  readonly confirmed: boolean
  readonly rejectedBy: string | null
}> {
  readonly input: Rec
}
const load = <T>(file: string, key: string): readonly T[] =>
  (JSON.parse(readFileSync(join(CORPUS, file), 'utf8')) as Record<string, T[]>)[key]!
const SQL_PINS = load<SqlPin>(
  'r305-c2-w1-sql-escaped-literal-and-orm-fp.json',
  'sqlContainmentPins',
)
const FB_PINS = load<FbPin>(
  'r305-c2-w1-file-boundary-open-then-403-and-basename-fp.json',
  'fileBoundaryVfsPins',
)
const sqlPin = (id: string): SqlContainmentRound => {
  const p = SQL_PINS.find(x => x.id === id)
  assert.ok(p, `missing SQL pin ${id}`)
  return structuredClone(p.round) as SqlContainmentRound
}
type Mutable<T> = { -readonly [K in keyof T]: Mutable<T[K]> }

/** JSON fixture -> host objects: `witness` exchanges are sealed, `attested: true` sentinels / snapshots are host-attested. */
function hydrate(v: unknown, key = ''): unknown {
  if (Array.isArray(v)) return v.map(x => hydrate(x))
  if (!v || typeof v !== 'object') return v
  const r = v as Rec
  if (typeof r.witness === 'string') {
    const { witness, ...rest } = r
    return sealWitnessedWireExchange({
      ...rest,
      hostWitness: createHostVerifiedExchangeWitness(witness as string),
    } as never)
  }
  if ('attested' in r) {
    const { attested, ...rest } = r
    if (!attested) return rest
    return key === 'sentinel'
      ? attestFileBoundarySentinel(rest as never)
      : attestFileBoundaryDirSnapshot(rest as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x, k)]))
}
const fbPin = (id: string): Rec => {
  const p = FB_PINS.find(x => x.id === id)
  assert.ok(p, `missing file-boundary pin ${id}`)
  return structuredClone(p.input)
}
const runFb = (raw: Rec) => evaluateFileBoundaryOracle(hydrate(raw) as FileBoundaryInput)
const vfsOf = (raw: Rec) =>
  raw.vfs as { capture: { opens: Rec[] }; concurrent: Rec[]; sentinel: Rec }

describe('C2-W1 SQL Token-Containment Law: R3-05 corpus pins', () => {
  it('ships both sides beside the boundary (confirming noisy-TP twins + rejecting FP pins)', () => {
    assert.ok(SQL_PINS.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(SQL_PINS.filter(p => p.side === 'fp').length >= 10)
    for (const p of SQL_PINS) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })
  for (const pin of SQL_PINS)
    it(`${pin.side.toUpperCase()} ${pin.id}: ${pin.description}`, () => {
      const v = settleQueryDifferentialRound(sqlPin(pin.id))
      assert.equal(v.confirmed, pin.expected.confirmed, `${pin.id}: ${v.reason}`)
      assert.equal(v.reasonCode, pin.expected.reasonCode, `${pin.id}: ${v.reason}`)
      assert.equal(v.oracleId, 'query_differential')
      assert.equal(v.witnessExchangeId, 'sql-probe')
    })
  it('pure: the same round always settles to the same verdict', () => {
    const r = sqlPin('sql-containment-quote-breakout-tp')
    assert.deepEqual(settleQueryDifferentialRound(r), settleQueryDifferentialRound(r))
  })
})

describe('C2-W1 SQL Token-Containment Law: inline adversarial variants', () => {
  const TP = 'sql-containment-quote-breakout-tp'
  const settle = (edit: (r: Mutable<SqlContainmentRound>) => void) => {
    const r = sqlPin(TP) as Mutable<SqlContainmentRound>
    edit(r)
    return settleQueryDifferentialRound(r as SqlContainmentRound)
  }
  const entries = (r: Mutable<SqlContainmentRound>) => {
    assert.equal(r.journal.kind, 'complete')
    return (r.journal as Extract<Mutable<SqlContainmentRound>['journal'], { kind: 'complete' }>)
      .entries
  }
  const canary = (r: Mutable<SqlContainmentRound>) => {
    assert.equal(r.canary.kind, 'host_minted')
    return r.canary as Extract<Mutable<SqlContainmentRound>['canary'], { kind: 'host_minted' }>
  }
  it('a canary below the 127-bit floor or without a host-placed quote rejects', () => {
    assert.equal(
      settle(r => void (canary(r).entropyBits = 126.9)).reasonCode,
      'canary_entropy_too_narrow',
    )
    assert.equal(settle(r => void (canary(r).quoteOffset = 0)).reasonCode, 'canary_not_host_minted')
    assert.equal(
      settle(r => void (canary(r).quoteOffset = 1.5)).reasonCode,
      'canary_not_host_minted',
    )
  })
  it('the mint must precede the probe, and an unstamped other exchange fails closed', () => {
    assert.equal(settle(r => void (canary(r).mintedOrder = 10)).reasonCode, 'canary_not_fresh')
    assert.equal(
      settle(r => void (r.others[0]!.stamp = { kind: 'unstamped' })).reasonCode,
      'arm_unstamped',
    )
    assert.equal(
      settle(r => void (r.probe.stamp = { kind: 'unstamped' })).reasonCode,
      'arm_stamp_malformed',
    )
  })
  it('a statement outside the probe span or on another epoch never credits', () => {
    assert.equal(
      settle(r => void (entries(r)[0]!.hostOrder = 20)).reasonCode,
      'baseline_is_bound_param',
    )
    assert.equal(
      settle(r => void (entries(r)[0]!.hostOrder = 25)).reasonCode,
      'baseline_is_bound_param',
    )
    assert.equal(
      settle(r => void (entries(r)[0]!.orderEpochId = 'other' as never)).reasonCode,
      'sensor_epoch_mismatch',
    )
  })
  it('an unreadable statement (unterminated literal after the break) never confirms', () => {
    const r = settle(r => {
      const e = entries(r)[0]!
      if (e.text.kind === 'whole') e.text.sql = `${e.text.sql} '`
    })
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'sql_unreadable')
  })
  it('a double-quoted Postgres identifier holding the canary is no literal break', () => {
    const r = settle(r => {
      const c = canary(r)
      const v = c.value.replace("'||'", '"||"')
      c.value = v
      r.probe.pathAndQuery = `/api/items/search?q=${encodeURIComponent(v)}&page=1`
      entries(r)[0]!.text = { kind: 'whole', sql: `SELECT id FROM items WHERE "${v}" = 1` }
    })
    assert.equal(r.confirmed, false)
  })
  it('the canary in two request leaves is no single slot', () => {
    const r = settle(r => {
      const v = canary(r).value
      r.probe.pathAndQuery = `/api/items/search?q=${encodeURIComponent(v)}&page=${encodeURIComponent(v)}`
    })
    assert.equal(r.reasonCode, 'canary_not_in_slot')
  })
})

describe('C2-W1 VFS inode file-boundary sensor: R3-05 corpus pins', () => {
  it('ships both sides beside the boundary (confirming TP twins + rejecting FP pins)', () => {
    assert.ok(FB_PINS.filter(p => p.side === 'tp').length >= 2)
    assert.ok(FB_PINS.filter(p => p.side === 'fp').length >= 10)
    for (const p of FB_PINS) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })
  for (const pin of FB_PINS)
    it(`${pin.side.toUpperCase()} ${pin.id}: ${pin.description}`, () => {
      const v = runFb(fbPin(pin.id))
      assert.equal(
        v.confirmed,
        pin.expected.confirmed,
        `${pin.id}: ${v.reasonCode} ${JSON.stringify(v.evidence)}`,
      )
      assert.equal(
        v.rejectedBy,
        pin.expected.rejectedBy,
        `${pin.id}: ${JSON.stringify(v.evidence)}`,
      )
    })
  it('without the VFS plane a blind 2xx read keeps rejecting (the wire-only witness is unchanged)', () => {
    const raw = fbPin('fb-vfs-read-blind-open-tp')
    delete raw.vfs
    assert.equal(runFb(raw).rejectedBy, 'sentinel_absent_from_variant')
  })
})

describe('C2-W1 VFS inode file-boundary sensor: inline adversarial variants', () => {
  it('a read_write open credits the blind read; a write-only open does not', () => {
    const rw = fbPin('fb-vfs-read-blind-open-tp')
    vfsOf(rw).capture.opens[0]!.access = 'read_write'
    assert.equal(runFb(rw).confirmed, true)
    const w = fbPin('fb-vfs-read-blind-open-tp')
    vfsOf(w).capture.opens[0]!.access = 'write'
    assert.equal(runFb(w).rejectedBy, 'sentinel_absent_from_variant')
  })
  it('an O_PATH touch of the target before the variant was sent rejects as foreign activity', () => {
    const raw = fbPin('fb-vfs-read-blind-open-tp')
    const opens = vfsOf(raw).capture.opens
    opens.unshift({ ...opens[0]!, hostOrder: 101, access: 'path_only' })
    assert.equal(runFb(raw).rejectedBy, 'foreign_activity_in_window')
  })
  it('malformed or non-monotonic capture records and malformed inode ids fail closed', () => {
    const order = fbPin('fb-vfs-read-blind-open-tp')
    const opens = vfsOf(order).capture.opens
    opens.push({ ...opens[0]!, hostOrder: 121 })
    assert.equal(runFb(order).rejectedBy, 'sentinel_absent_from_variant')
    const ino = fbPin('fb-vfs-read-blind-open-tp')
    for (const s of [vfsOf(ino).sentinel, vfsOf(ino).capture.opens[0]!])
      (s as { inode: Rec }).inode = { dev: '2049', ino: '0131077' }
    assert.equal(runFb(ino).rejectedBy, 'sentinel_absent_from_variant')
  })
  it('an unstamped concurrent exchange fails closed', () => {
    const raw = fbPin('fb-vfs-read-blind-open-tp')
    vfsOf(raw).concurrent.push({ sentOrder: null, doneOrder: null })
    assert.equal(runFb(raw).rejectedBy, 'chronology_mismatch')
  })
  it('a write-mode plane carrying a read secret target is unbound', () => {
    const raw = fbPin('fb-vfs-write-inode-tp')
    vfsOf(raw).sentinel = { kind: 'read_secret', file: '/var/lib/x', inode: { dev: '1', ino: '2' } }
    assert.equal(runFb(raw).rejectedBy, 'sentinel_location_invalid')
  })
})

describe('C2-W1 SQL Token-Containment Law: KIS capsule round-trip', () => {
  for (const id of [
    'sql-containment-quote-breakout-tp',
    'sql-containment-escaped-doubled-quote-fp',
  ])
    it(`${id}: captures, parses and replays to the live verdict`, () => {
      const round = sqlPin(id)
      const live = settleQueryDifferentialRound(round)
      const snap = captureQueryDifferentialSnapshot(round, live, {})
      assert.equal(snap.outcome, live.confirmed ? 'confirmed' : 'rejected')
      assert.equal(snap.claims.probe, 'sql-probe')
      assert.deepEqual(snap.claims.controls, [])
      assert.deepEqual(snap.claims.transcript, ['sql-probe', 'sql-setup'])
      assert.equal(snap.canaries.length, 1)
      assert.equal(snap.canaries[0]!.value, (round.canary as { value: string }).value)
      const persisted = JSON.parse(JSON.stringify(round)) as Record<string, unknown>
      assert.equal(queryDiffRoundParses(persisted), true)
      assert.equal(replayQueryDifferentialRound(round).confirmed, live.confirmed)
      assert.equal(replayQueryDifferentialRound(round).reasonCode, snap.verdict.reasonCode)
    })
  it('maps every recorded exchange (probe + others) and refuses a malformed persisted round', () => {
    const round = sqlPin('sql-containment-quote-breakout-tp')
    const mapped = mapQueryDiffExchanges(round, e => ({ ...e, exchangeId: `m-${e.exchangeId}` }))
    assert.deepEqual(
      queryDiffExchangesOf(mapped).map(e => e.exchangeId),
      ['m-sql-probe', 'm-sql-setup'],
    )
    const persisted = JSON.parse(JSON.stringify(round)) as Record<string, unknown>
    assert.equal(queryDiffRoundParses({ ...persisted, journal: { kind: 'complete' } }), false)
    assert.equal(queryDiffRoundParses({ ...persisted, others: 'none' }), false)
    assert.equal(queryDiffRoundParses({ ...persisted, kind: 'other' }), false)
  })
})
