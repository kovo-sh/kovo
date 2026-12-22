/**
 * @kernel
 * KU-1: the DB row-diff stage's peer command-transition credit (`peer_command_transition`), end to end through the
 * production sealer (`settleDbRowDiff`). A canary-less small-integer command write (`POST /api/v1/records/42?command=
 * approve` flipping a state enum and stamping the caller) credits only when the discharging third-tenant peer's own run
 * of the same command moved the peer's row through the exact same state transition (`s3 ≺ peerOwn ≺ s4 ≺ s5`), every
 * other changed column is a symmetric caller stamp, both windows move their row alone, and the peer's byte re-send
 * (`s5 ≺ peerOwnRepeat ≺ s6`) proves no counter tick (idempotent, a 2-cycle toggle, or a clean state-conflict refusal
 * with the row unmoved). Synthetic names only; each rejecting clean twin pins one FP bypass class.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  ACTOR,
  OWNER,
  PEER,
  assertConfirmed,
  deniedReplay,
  ex,
  owned,
  reasonOf,
  row,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Cells,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

const PATH = '/api/v1/records/42?command=approve'
const STAMP = '2026-01-01T00:00:00Z'
const LATER = '2026-01-02T00:00:00Z'

/** A record: a state enum, a caller stamp, a text title and a temporal stamp (`extra`: more typed columns). */
const rec = (
  status: string,
  by: string | null,
  extra: Cells = {},
  at: string = STAMP,
  title = 'quarterly plan',
): Cells => ({
  status: ['enum', status],
  approved_by: ['signed_int', by],
  title: ['text', title],
  updated_at: ['temporal', at],
  ...extra,
})
const peerRec = (status: string, by: string | null, extra: Cells = {}, at: string = STAMP) =>
  rec(status, by, extra, at, 'peer notes')

/** Each party's identity row: the actor is user `2`, the peer user `3` (low-entropy keys the stamp names). */
const USERS = [
  row('users', '1', owned(OWNER), { handle: ['text', 'owner'] }),
  row('users', '2', owned(ACTOR), { handle: ['text', 'attacker'] }),
  row('users', '3', owned(PEER), { handle: ['text', 'peer'] }),
]
const everyRead = { s0: USERS, s1: USERS, s2: USERS, s3: USERS, s4: USERS, s5: USERS, s6: USERS }

const probe = (path = PATH, body?: unknown): Raw => wire(ACTOR, 'POST', path, 200, undefined, body)
/** The peer's byte re-send of its own run, answered `status` (default: served). */
const resend =
  (status = 200) =>
  (own: Raw): Raw => ({
    ...own,
    status,
    responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'conflict' }),
  })

interface Transition {
  readonly v?: { readonly before: Cells; readonly after: Cells }
  readonly p?: { readonly before: Cells; readonly after: Cells; readonly repeated?: Cells }
  readonly repeat?: ((own: Raw) => Raw) | null
}

/** The approve command: `status 100 -> 200`, `approved_by null -> caller`, on both rows; the repeat is idempotent. */
function command(t: Transition = {}, o: Partial<BracketScenario> = {}): BracketScenario {
  const v = t.v ?? { before: rec('100', null), after: rec('200', '2') }
  const p = t.p ?? { before: peerRec('100', null), after: peerRec('200', '3') }
  const repeated = p.repeated ?? p.after
  return {
    mode: 'write',
    table: 'records',
    pk: '42',
    peerPk: '43',
    probe: probe(),
    target: { s0: v.before, s1: v.before, s2: v.after, s3: v.after },
    peerAt: {
      s0: p.before,
      s1: p.before,
      s2: p.before,
      s3: p.before,
      s4: p.after,
      s5: p.after,
      s6: repeated,
    },
    extra: everyRead,
    transition: { repeat: t.repeat === undefined ? resend() : t.repeat },
    ...o,
  }
}

describe('KU-1 peer_command_transition: paired true positives', () => {
  test('a canary-less approve command on the owner row confirms on the peer’s identical idempotent transition', () => {
    assertConfirmed(command())
  })

  test('a 2-cycle toggle: the peer’s repeat moves the state column back to its pre-state', () => {
    const p = {
      before: peerRec('100', null),
      after: peerRec('200', '3'),
      repeated: peerRec('100', null),
    }
    assertConfirmed(command({ p }))
  })

  test('a clean state-conflict refusal (409) of the repeat with the peer row unmoved', () => {
    assertConfirmed(command({ repeat: resend(409) }))
  })

  test('a state transition alone (no caller stamp) confirms', () => {
    const v = { before: rec('100', null), after: rec('200', null) }
    const p = { before: peerRec('100', null), after: peerRec('200', null) }
    assertConfirmed(command({ v, p }))
  })
})

describe('KU-1 mandatory rejecting clean-twin FP bypass pins', () => {
  test('hit_counter_monotonic_tick: access_count 0 -> 1 -> 2 on the repeat never credits', () => {
    const count = (n: string): Cells => ({ access_count: ['unsigned_int', n] })
    const v = { before: rec('100', null, count('0')), after: rec('100', null, count('1')) }
    const p = {
      before: peerRec('100', null, count('0')),
      after: peerRec('100', null, count('1')),
      repeated: peerRec('100', null, count('2')),
    }
    assert.equal(reasonOf(settle(command({ v, p }))), 'db_row_diff_counter_not_idempotent')
  })

  test('timestamp_only_last_accessed: only catalog temporal columns move', () => {
    const v = { before: rec('100', null), after: rec('100', null, {}, LATER) }
    const p = { before: peerRec('100', null), after: peerRec('100', null, {}, LATER) }
    assert.equal(reasonOf(settle(command({ v, p }))), 'db_row_diff_no_creditable_change')
  })

  describe('self_assign_or_reparent_only', () => {
    test('assignee_id null -> actor alone (a symmetric stamp with no state column)', () => {
      const v = { before: rec('100', null), after: rec('100', '2') }
      const p = { before: peerRec('100', null), after: peerRec('100', '3') }
      assert.equal(reasonOf(settle(command({ v, p }))), 'db_row_diff_actor_principal_value')
    })

    test('the client sends the actor’s own id', () => {
      const scenario = command({}, { probe: probe(PATH, { approver: '2' }) })
      assert.equal(reasonOf(settle(scenario)), 'db_row_diff_actor_principal_value')
    })

    test('the write flips the row owner to the actor (a re-parent into its custody)', () => {
      const ownerAt = { s2: owned(ACTOR), s3: owned(ACTOR), s4: owned(ACTOR), s5: owned(ACTOR) }
      const scenario = command({}, { ownerAt: { ...ownerAt, s6: owned(ACTOR) } })
      assert.equal(reasonOf(settle(scenario)), 'db_row_diff_actor_principal_value')
    })
  })

  describe('authorized_shared_or_actor_linked_row', () => {
    test('the row already names the actor in s0 (a shared / linked row)', () => {
      const shared = { shared_with: ['signed_int', '2'] } as const
      const v = { before: rec('100', null, shared), after: rec('200', '2', shared) }
      const p = {
        before: peerRec('100', null, { shared_with: ['signed_int', null] }),
        after: peerRec('200', '3', { shared_with: ['signed_int', null] }),
      }
      assert.equal(reasonOf(settle(command({ v, p }))), 'db_row_diff_row_owner_unattested')
    })

    test('the row is the actor’s own', () => {
      assert.equal(
        reasonOf(settle(command({}, { owner: owned(ACTOR) }))),
        'db_row_diff_row_owned_by_actor',
      )
    })

    test('the peer is served the probe’s own request (no read isolation): no denied control', () => {
      const timeline: BracketScenario['timeline'] = pr => [
        snap('s0'),
        ex('anon', deniedReplay(null, pr, 401)),
        ex('outsider', wire(PEER, pr.method, pr.pathAndQuery!, 200)),
        snap('s1'),
        ex('probe', pr),
        snap('s2'),
        snap('s3'),
      ]
      assert.equal(reasonOf(settle(command({}, { timeline }))), 'db_row_diff_control_not_denied')
    })
  })
})

describe('KU-1 window guards fail closed', () => {
  test('a window-less bracket keeps the canary-only small-integer credit', () => {
    assert.equal(
      reasonOf(settle(command({}, { transition: undefined }))),
      'db_row_diff_actor_principal_value',
    )
    const v = { before: rec('100', null), after: rec('200', null) }
    const p = { before: peerRec('100', null), after: peerRec('200', null) }
    assert.equal(
      reasonOf(settle(command({ v, p }, { transition: undefined }))),
      'db_row_diff_unattributed_change',
    )
  })

  test('no repeat ran: the anti-counter proof is unwitnessed', () => {
    assert.equal(reasonOf(settle(command({ repeat: null }))), 'db_row_diff_counter_not_idempotent')
  })

  for (const status of [401, 403, 404, 412, 429, 500]) {
    test(`a repeat answered ${status} is no state conflict`, () => {
      assert.equal(
        reasonOf(settle(command({ repeat: resend(status) }))),
        'db_row_diff_counter_not_idempotent',
      )
    })
  }

  test('a 409 repeat whose peer row still moved', () => {
    const p = {
      before: peerRec('100', null),
      after: peerRec('200', '3'),
      repeated: peerRec('300', '3'),
    }
    assert.equal(
      reasonOf(settle(command({ p, repeat: resend(409) }))),
      'db_row_diff_counter_not_idempotent',
    )
  })

  test('the peer’s transition differs from the probe’s (another command)', () => {
    const p = { before: peerRec('100', null), after: peerRec('300', '3') }
    assert.equal(reasonOf(settle(command({ p }))), 'db_row_diff_unattributed_change')
  })

  test('the peer row starts in another state (no identical pre-state)', () => {
    const p = { before: peerRec('150', null), after: peerRec('200', '3') }
    assert.equal(reasonOf(settle(command({ p }))), 'db_row_diff_unattributed_change')
  })

  test('a free-text column moving beside the state column never credits', () => {
    const v = {
      before: rec('100', null),
      after: { ...rec('200', '2'), title: ['text', 'x'] } as Cells,
    }
    const p = {
      before: peerRec('100', null),
      after: { ...peerRec('200', '3'), title: ['text', 'x'] } as Cells,
    }
    assert.equal(reasonOf(settle(command({ v, p }))), 'db_row_diff_unattributed_change')
  })

  test('a sibling row moving inside the peer window is a second mover', () => {
    const sib = (n: string) => row('records', '44', owned(OWNER), rec(n, null))
    const extra = {
      ...everyRead,
      s0: [...USERS, sib('100')],
      s1: [...USERS, sib('100')],
      s2: [...USERS, sib('100')],
      s3: [...USERS, sib('100')],
      s4: [...USERS, sib('200')],
      s5: [...USERS, sib('200')],
      s6: [...USERS, sib('200')],
    }
    assert.equal(reasonOf(settle(command({}, { extra }))), 'db_row_diff_ambient_drift')
  })

  test('a second exchange inside the peer window intrudes', () => {
    const intrude = wire(OWNER, 'GET', '/api/v1/records/42', 200, { id: 42 })
    const scenario = command({}, { transition: { repeat: resend(), intrude } })
    assert.equal(reasonOf(settle(scenario)), 'db_row_diff_window_intruded')
  })
})
