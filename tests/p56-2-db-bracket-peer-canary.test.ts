/**
 * The DB write bracket's third-tenant peer replay against the probe's own mutation (Rung 1, `<5s`, `$0`):
 *   - a probe carrying the round's mutation canary beside a served owner baseline settles over HTTP, so no peer replay
 *     lands that canary first: the probe itself moves the row;
 *   - a canary write the settlement binds no owner canary for (its GET hides the planted marker, or shows another row's)
 *     keeps the peer replay: it confirms only on the DB row diff, and an unmarked write opens the same bracket;
 *   - every other write (a flag flip, a delete) keeps its byte-identical peer replay inside `(s0, s1)`, after the
 *     anonymous one, and still confirms on the DB row diff, a served owner canary and baseline included;
 *   - a peer write that landed the same bytes first leaves the probe an empty delta, which is never sealed as a no-op;
 *   - clean twins never confirm.
 * Real seams: `CodingProveHost` -> `RequestBroker` -> 127.0.0.1 apps over real SQLite files -> the untouched kernel; the
 * lab's checkout and its in-container `sqlite3` CLI are the faked edges.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'
import {
  openDbMutationWitnessLedger,
  type DbMutationDeltaInput,
} from '../src/server/runtime/lab/lab-db-mutation-delta.ts'
import {
  newDbBracketLedger,
  type DbBracketPhase,
} from '../src/server/verify/coding-prove/prove-db-bracket-ledger.ts'
import { sealRoundMutationWitness } from '../src/server/verify/coding-prove/prove-db-universe-port.ts'
import { newSharedRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  CANARY_WRITE,
  CREATED,
  TYPED_CANARY_WRITE,
  UNMARKED_CANARY_WRITE,
  planted,
  probeOf,
  prove,
  readAs,
  who,
} from './helpers/db-bracket-peer-loopback.ts'

/** bob's own read of the record, filling no slot. */
const PLAIN_OWNER_READ = "await kovo.user('bob').fetch(url);"
const FLAG_WRITE = probeOf('PATCH', '{ exported: 1 }')
const DELETE = probeOf('DELETE', '{}')

describe('a canary write beside a served owner baseline defers the peer replay', () => {
  for (const [target, setup] of [
    ['created in-round', () => CREATED],
    ['host-planted', planted],
  ] as const)
    it(`TP twin: ${target}: the probe lands its own canary, and its delta is sealed`, async t => {
      const r = await prove(t, 'open', 'write', pk =>
        [setup(pk), readAs('beforeRead'), CANARY_WRITE, readAs('afterRead')].join('\n'),
      )
      assert.deepEqual(who(r.toProbe), ['anonymous', 'alice'], r.dump)
      assert.equal(r.toProbe.at(-1)!.moved, true, r.dump)
      assert.ok(r.count('db_row_bracket.peer_deferred') >= 1, r.dump)
      assert.ok(r.count('db_mutation_witness.sealed.complete') >= 1, r.dump)
      assert.equal(r.count('db_mutation_witness.masked_by_control'), 0, r.dump)
    })

  it('a canary write with no owner baseline keeps its peer replay', async t => {
    const r = await prove(t, 'peer_denied', 'write', pk => `${planted(pk)}\n${CANARY_WRITE}`)
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
  })

  it('clean twin: an owner-only app never confirms', async t => {
    const r = await prove(t, 'owner_only', 'write', () =>
      [CREATED, readAs('beforeRead'), CANARY_WRITE, readAs('afterRead')].join('\n'),
    )
    assert.ok(r.count('db_row_bracket.peer_deferred') >= 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })
})

describe('a canary write with no bound owner canary keeps its peer replay', () => {
  const script = (pk: string) => [planted(pk), readAs('beforeRead'), TYPED_CANARY_WRITE].join('\n')

  const plainRead = (pk: string) => [planted(pk), PLAIN_OWNER_READ, TYPED_CANARY_WRITE].join('\n')

  // The owner read fills no slot here. A `beforeRead` one arms the host's owner re-reads inside `(s0, s1)`, and the
  // kernel's run veto refuses the DB row diff over them (`db_row_diff_victim_wire_write`).
  it('TP twin: the owner GET hides the marker: the probe still confirms on the DB row diff', async t => {
    const r = await prove(t, 'peer_denied', 'write', plainRead, 'hides_title')
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
  })

  for (const [name, write, unclaimed] of [
    ['a probed', TYPED_CANARY_WRITE, false],
    ['an unmarked', UNMARKED_CANARY_WRITE, true],
  ] as const)
    it(`a bound baseline that hides the marker never defers the peer of ${name} write`, async t => {
      const steps = (pk: string) => [planted(pk), readAs('beforeRead'), write].join('\n')
      const r = await prove(t, 'peer_denied', 'write', steps, 'hides_title')
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
      assert.equal(r.count('db_row_bracket.opened.unclaimed') >= 1, unclaimed, r.dump)
      if (unclaimed) assert.equal(r.out.confirmed, false, r.dump)
    })

  for (const [name, steps] of [
    ['a bound baseline', script],
    ['a plain owner read', plainRead],
  ] as const)
    it(`clean twin: an owner-only app never confirms (${name})`, async t => {
      const r = await prove(t, 'owner_only', 'write', steps, 'hides_title')
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
    })

  it("a served baseline of the owner's other row never defers the probed row's peer", async t => {
    const r = await prove(t, 'peer_denied', 'write', pk =>
      [`{${CREATED}`, `${readAs('beforeRead')} }`, planted(pk), CANARY_WRITE].join('\n'),
    )
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(r.count('db_row_bracket.peer_deferred'), 0, r.dump)
  })
})

describe('a write with no mutation canary keeps the peer replay inside (s0, s1)', () => {
  it('a landed peer replay is byte-identical, follows the anonymous one, and seals no no-op', async t => {
    const r = await prove(t, 'open', 'write', pk => `${planted(pk)}\n${FLAG_WRITE}`)
    const [anon, peer, probe] = r.toProbe
    assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
    assert.equal(peer!.sent, probe!.sent, r.dump)
    assert.deepEqual([anon!.moved, peer!.moved, probe!.moved], [false, true, false], r.dump)
    assert.ok(r.count('db_mutation_witness.masked_by_control') >= 1, r.dump)
    assert.equal(r.count('db_mutation_witness.sealed.complete'), 0, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })

  // A served owner canary and baseline alone must not defer the peer: these findings confirm only on the DB row diff.
  for (const [name, mode, steps] of [
    ['a flag write', 'write', [FLAG_WRITE]],
    ['a delete', 'delete', [DELETE, readAs('afterRead')]],
  ] as const) {
    const script = () => [CREATED, readAs('beforeRead'), ...steps].join('\n')
    it(`TP twin: ${name} on a created, read-back record still confirms`, async t => {
      const r = await prove(t, 'peer_denied', mode, script)
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
      assert.equal(r.count('sensors.db_diff.mutated'), 2, r.dump)
    })
    it(`clean twin: ${name} an owner-only app refuses never confirms`, async t => {
      const r = await prove(t, 'owner_only', mode, script)
      assert.deepEqual(who(r.toProbe), ['anonymous', 'carol', 'alice'], r.dump)
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(r.count('db_mutation_witness.masked_by_control'), 0, r.dump)
      assert.equal(r.count('sensors.db_diff.no_mutation'), 1, r.dump)
      assert.equal(r.count('sensors.db_diff.mutated'), 0, r.dump)
    })
  }
})

describe('sealRoundMutationWitness: the control window', () => {
  const PHASES = { s0PreControl: 's0', s1PreProbe: 's1', s2PostProbe: 's2' } as const
  const row = (table: string, exported: string): DbRowObservation => ({
    ...{ table, pk: 'r1', presence: 'present' },
    owner: { kind: 'owned', principal: 'bob', tenant: 'tenant-bob' },
    cells: [
      { column: 'exported', valueClass: 'boolean', value: { kind: 'text', spelling: exported } },
    ],
  })
  /** Seal over three reads, each giving `[records.exported, jobs.exported]`. */
  function seal(
    reads: readonly [string, string][],
    controlWrites: 'all_refused' | 'may_have_landed',
  ) {
    const ledger = newDbBracketLedger()
    for (const [i, phase] of (Object.keys(PHASES) as (keyof typeof PHASES)[]).entries()) {
      const rows = [row('records', reads[i]![0]), row('jobs', reads[i]![1])]
      const fact: HostDbRowSnapshotFact = {
        ...{ snapshotId: `epoch:${phase}`, epochId: 'epoch', phase: PHASES[phase] },
        ...{ ownershipDigest: 'a'.repeat(64), catalogDigest: 'c'.repeat(64) },
        span: { startOrder: i * 2, endOrder: i * 2 + 1 },
        tables: ['records', 'jobs'],
        capture: { kind: 'complete', rows, rowCount: rows.length, digest: 'd'.repeat(64) },
        hostSignature: 'e'.repeat(64),
      }
      const plane = [] as unknown as (typeof ledger.snapshots)[number]['plane']
      ledger.snapshots.push({ phase: phase satisfies DbBracketPhase, fact, plane })
    }
    const counted: string[] = []
    const sealed: DbMutationDeltaInput[] = []
    const real = openDbMutationWitnessLedger()
    sealRoundMutationWitness(
      {
        onCounter: name => void counted.push(name.replace('coding_prove.db_mutation_witness.', '')),
        dbMutationWitnesses: { seal: input => (sealed.push(input), real.seal(input)) },
      },
      { fork: newSharedRoundForkLedger(), dbRowSnapshots: ledger },
      { exchangeId: 'ex-probe', controlWrites },
      () => ({
        originQuiesce: {
          kind: 'broker_origin_quiesced',
        } as ReturnType<Parameters<typeof sealRoundMutationWitness>[3]>['originQuiesce'],
      }),
    )
    return { counted, ambient: sealed.map(s => s.ambientTables) }
  }

  it('an empty delta behind a landed control write seals nothing', () => {
    const r = seal(
      [
        ['0', '0'],
        ['1', '0'],
        ['1', '0'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['masked_by_control'], ambient: [] })
  })
  it('an empty delta behind refused controls is a real no-op, ambient drift included', () => {
    const still = seal(
      [
        ['0', '0'],
        ['0', '0'],
        ['0', '0'],
      ],
      'all_refused',
    )
    assert.deepEqual(still, { counted: ['sealed.complete'], ambient: [[]] })
    const drift = seal(
      [
        ['0', '0'],
        ['0', '1'],
        ['0', '1'],
      ],
      'all_refused',
    )
    assert.deepEqual(drift, { counted: ['sealed.complete'], ambient: [['jobs']] })
  })
  it('a served control that moved no row masks nothing', () => {
    const r = seal(
      [
        ['0', '0'],
        ['0', '0'],
        ['0', '0'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['sealed.complete'], ambient: [[]] })
  })
  it('a probe that moved a row is sealed, with every table the control window moved as ambient', () => {
    const r = seal(
      [
        ['0', '0'],
        ['1', '1'],
        ['0', '1'],
      ],
      'may_have_landed',
    )
    assert.deepEqual(r, { counted: ['sealed.complete'], ambient: [['jobs', 'records']] })
  })
})
