/**
 * @kernel
 * CC-R3 Kernel 1/4 (Canary-Less R3 Items 6 & 7) on the small-domain value layer (`transition-value.ts`
 * `evaluateSmallDomainTransition`, `small-domain-diff.ts` `jsonFieldDeltaMiss` / `judgeJsonCommandCalibration`):
 *  1. key-aligned multi-field JSON deltas: every changed position is named at its own path with exactly its after value,
 *     or is a probe-disjoint side effect (no leaf there, no copy of its value), and the owner's later read holds every
 *     changed position (a denied request's side effect repeats under the controls);
 *  2. non-monotonic cross-key narrowing: a unit tick or a request-value delta never binds a cross-key number;
 *  3. REST/JSON `P_cal` / `P_cal2` command calibration: the owner's identical command on an independent entity moves the
 *     field, and a second identical command is terminal (unchanged) or a 2-cycle toggle; a counter climbs again.
 * Every rejecting case is a clean twin (`0` FP) of a confirming one.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { JsonCommandCycle } from '../src/server/kernel/causal/terminal-command-calibration.ts'
import {
  evaluateSmallDomainTransition,
  type SmallDomainOwnerRead,
  type SmallDomainProbeIntent,
  type SmallDomainTarget,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'

type Item = Record<string, unknown>
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
const ORIGIN = 'https://app-a.example.test'
const BASE: Item = { id: 'it-1', title: 'quarterly', archived: false, rev: 3, audit_seq: 12 }
const ARCHIVED: SmallDomainTarget = {
  kind: 'field',
  fieldPath: key('archived'),
  domain: { kind: 'boolean' },
}
const COUNT = (k: string): SmallDomainTarget => ({
  kind: 'field',
  fieldPath: key(k),
  domain: { kind: 'small_integer', min: 0, max: 1000 },
})

const served = (item: Item, id = 'it-1'): SmallDomainOwnerRead => ({
  kind: 'served',
  url: `/api/items/${id}`,
  document: { kind: 'json', root: { ...BASE, id, ...item } },
})
const json = (body: Item, at: string): SmallDomainProbeIntent => ({
  kind: 'body_text',
  codec: { kind: 'json' },
  text: JSON.stringify(body),
  path: key(at),
})

interface Scenario {
  readonly target?: SmallDomainTarget
  readonly before?: Item
  readonly reRead?: Item
  readonly after: Item
  readonly postReads?: readonly Item[]
  readonly intent: SmallDomainProbeIntent
  readonly path?: string
  readonly actor?: string
  readonly method?: string
}

function witness(s: Scenario): SmallDomainTransitionWitness {
  return {
    createResponse: { kind: 'json', root: BASE },
    entityPath: key('id'),
    target: s.target ?? ARCHIVED,
    ownerBefore: served(s.before ?? {}),
    stability: { kind: 're_read', read: served(s.reRead ?? s.before ?? {}) },
    ownerAfter: served(s.after),
    postReads: (s.postReads ?? []).map(r => served(r)),
    intent: s.intent,
    submission: {
      origin: ORIGIN,
      method: s.method ?? 'PATCH',
      pathAndQuery: s.path ?? '/api/items/it-1',
      actorIds: [s.actor ?? 'usr-prober'],
    },
  }
}
const verdict = (s: Scenario): string => {
  const r = evaluateSmallDomainTransition(witness(s))
  return r.ok ? 'confirmed' : r.reject
}

describe('CC-R3 Item 6: key-aligned multi-field JSON delta (@kernel)', () => {
  const archive = json({ archived: true }, 'archived')
  const sideEffects = { archived: true, rev: 4, updated_at: '2026-12-19T10:00:01Z' }
  const cases: readonly (readonly [string, Scenario, string])[] = [
    [
      'tp: two key-aligned named fields, persisted',
      {
        after: { archived: true, title: 'renamed' },
        postReads: [{ archived: true, title: 'renamed' }],
        intent: json({ archived: true, title: 'renamed' }, 'archived'),
      },
      'confirmed',
    ],
    [
      'tp: probe-disjoint version + timestamp side effects, persisted',
      { after: sideEffects, postReads: [sideEffects], intent: archive },
      'confirmed',
    ],
    [
      'fp: the same side effects with no persistence read (Gap 4b twin)',
      { after: sideEffects, intent: archive },
      'ambiguous_field_path',
    ],
    [
      'fp: a side effect that moved again under the controls',
      { after: sideEffects, postReads: [{ ...sideEffects, rev: 5 }], intent: archive },
      'ambiguous_field_path',
    ],
    [
      'fp: a predicted denial counter named beside the flip, ticking under the controls',
      {
        after: { archived: true, audit_seq: 13 },
        postReads: [{ archived: true, audit_seq: 14 }],
        intent: json({ archived: true, audit_seq: 13 }, 'archived'),
      },
      'ambiguous_field_path',
    ],
    [
      'fp: an unnamed counter whose value the body smuggles under another key',
      {
        after: { archived: true, audit_seq: 13 },
        postReads: [{ archived: true, audit_seq: 13 }],
        intent: json({ archived: true, note: '13' }, 'archived'),
      },
      'ambiguous_field_path',
    ],
    [
      'fp: a named field the server did not honor',
      {
        after: { archived: true, title: 'other' },
        postReads: [{ archived: true, title: 'other' }],
        intent: json({ archived: true, title: 'renamed' }, 'archived'),
      },
      'ambiguous_field_path',
    ],
    [
      'fp: a cross-key target (body never names the field) beside a co-change',
      {
        target: COUNT('rev'),
        after: { rev: 7, title: 'renamed' },
        postReads: [{ rev: 7, title: 'renamed' }],
        intent: json({ value: 7 }, 'value'),
      },
      'ambiguous_field_path',
    ],
    [
      'fp: a read-volatile position (no re-read) that differs on the post-read',
      {
        after: { archived: true, viewed: 'v2' },
        postReads: [{ archived: true, viewed: 'v3' }],
        intent: archive,
      },
      'ambiguous_field_path',
    ],
  ]
  for (const [name, s, want] of cases) test(name, () => assert.equal(verdict(s), want))
})

describe('CC-R3 Item 7a: non-monotonic cross-key narrowing (@kernel)', () => {
  /** A cross-key number write: `reads` brackets the controls with a pre-probe re-read, a later read, or neither. */
  const cross = (
    before: number,
    after: number,
    body: Item,
    reads: 're_read' | 'post_read' | 'none' = 'none',
    later = after,
  ): string => {
    const w = witness({
      target: COUNT('priority'),
      before: { priority: before },
      after: { priority: after },
      postReads: reads === 'post_read' ? [{ priority: later }] : [],
      intent: json(body, Object.keys(body)[0]!),
    })
    const r = evaluateSmallDomainTransition(
      reads === 're_read' ? w : { ...w, stability: { kind: 'single_read' } },
    )
    return r.ok ? 'confirmed' : r.reject
  }
  const cases: readonly (readonly [string, string, string])[] = [
    ['tp: a set-to-value step needs no bracketing read', cross(3, 7, { value: 7 }), 'confirmed'],
    [
      'tp: a unit step bracketed by the pre-probe re-read',
      cross(1, 2, { state: 2 }, 're_read'),
      'confirmed',
    ],
    ['tp: a unit step held by a later owner read', cross(4, 5, { v: 5 }, 'post_read'), 'confirmed'],
    ['fp: an unbracketed unit tick (0 -> 1)', cross(0, 1, { n: 1 }), 'probe_value_monotonic'],
    ['fp: an unbracketed unit tick (4 -> 5)', cross(4, 5, { page: 5 }), 'probe_value_monotonic'],
    [
      'fp: the request value as an increment (0 -> 7)',
      cross(0, 7, { by: 7 }),
      'probe_value_monotonic',
    ],
    [
      'fp: the request value as a decrement (10 -> 5)',
      cross(10, 5, { by: 5 }),
      'probe_value_monotonic',
    ],
    [
      'fp: a counter that ticks again on the later read',
      cross(4, 5, { v: 5 }, 'post_read', 6),
      'readback_unstable',
    ],
  ]
  for (const [name, got, want] of cases) test(name, () => assert.equal(got, want))
})

describe('CC-R3 Item 7b: REST/JSON P_cal / P_cal2 command calibration (@kernel)', () => {
  interface Command {
    readonly target?: SmallDomainTarget
    readonly before?: Item
    readonly after?: Item
    readonly afterAgain?: Item
    readonly cal?: readonly [Item, Item, Item]
    readonly calPath?: string
    readonly calId?: string
    readonly body?: JsonCommandCycle<SmallDomainOwnerRead>['body']
    readonly calBody?: JsonCommandCycle<SmallDomainOwnerRead>['body']
    readonly actor?: string
    readonly single?: true
  }
  const cycle = (c: Command, after: Item): JsonCommandCycle<SmallDomainOwnerRead> => {
    const id = c.calId ?? 'it-9'
    return {
      submission: {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: c.calPath ?? `/api/items/${id}/archive`,
      },
      body: c.calBody ?? c.body ?? { kind: 'bodyless' },
      after: served(after, id),
    }
  }
  function commandVerdict(c: Command): string {
    const id = c.calId ?? 'it-9'
    const [calBefore, first, second] = c.cal ?? [
      {},
      { archived: true, rev: 4 },
      { archived: true, rev: 4 },
    ]
    const after = c.after ?? { archived: true, rev: 4 }
    const intent: SmallDomainProbeIntent = {
      kind: 'calibrated_json_command',
      body: c.body ?? { kind: 'bodyless' },
      calibration: {
        principals: {
          targetOwner: 'usr-owner',
          calibrationCreator: 'usr-owner',
          calibrationSubmitter: 'usr-owner',
        },
        createResponse: { kind: 'json', root: { ...BASE, id } },
        before: served(calBefore, id),
        cycles: [cycle(c, first), cycle(c, second)],
        settle: { kind: 'repeat_served' },
      },
      afterAgain: served(c.afterAgain ?? after),
    }
    const w = witness({
      target: c.target,
      before: c.before,
      after,
      intent,
      path: '/api/items/it-1/archive',
      method: 'POST',
      actor: c.actor,
    })
    const r = evaluateSmallDomainTransition(
      c.single === undefined ? w : { ...w, stability: { kind: 'single_read' } },
    )
    return r.ok ? 'confirmed' : r.reject
  }
  const cases: readonly (readonly [string, Command, string])[] = [
    [
      'tp: terminal P_cal2 (the second command leaves the field set), calibrated rev side effect',
      {},
      'confirmed',
    ],
    [
      'tp: a 2-cycle toggle P_cal2 (the second command flips it back)',
      { cal: [{}, { archived: true }, { archived: false }], after: { archived: true } },
      'confirmed',
    ],
    [
      'tp: an identical JSON command body on every cycle',
      { body: { kind: 'json', text: '{"reason":"cleanup"}' } },
      'confirmed',
    ],
    [
      'fp: a monotonic counter command climbs again on P_cal2',
      { target: COUNT('rev'), cal: [{}, { rev: 4 }, { rev: 5 }], after: { rev: 4 } },
      'calibration_not_idempotent',
    ],
    [
      'fp: a target co-change the owner calibration never produced',
      { after: { archived: true, rev: 4, title: 'renamed' } },
      'ambiguous_field_path',
    ],
    [
      'fp: the calibration ran another command',
      { calPath: '/api/items/it-9/unarchive' },
      'calibration_command_mismatch',
    ],
    [
      'fp: the calibration body differs from the probe body',
      {
        body: { kind: 'json', text: '{"reason":"a"}' },
        calBody: { kind: 'json', text: '{"reason":"b"}' },
      },
      'calibration_command_mismatch',
    ],
    [
      'fp: wrong direction (the target started where the calibration ended)',
      { before: { archived: true }, after: { archived: false, rev: 4 } },
      'calibration_before_mismatch',
    ],
    [
      'fp: the calibration command never moved the field',
      { cal: [{}, { rev: 4 }, { rev: 4 }] },
      'calibration_no_transition',
    ],
    [
      "fp: the readback did not persist (after !== after')",
      { afterAgain: { archived: false, rev: 4 } },
      'readback_unstable',
    ],
    ['fp: the prober is the calibrating owner', { actor: 'usr-owner' }, 'calibration_not_owner'],
    [
      'fp: the calibration entity is the victim itself',
      { calId: 'it-1' },
      'calibration_entity_unbound',
    ],
    ['fp: no post-control owner re-read', { single: true }, 'post_control_re_read_missing'],
  ]
  for (const [name, c, want] of cases) test(name, () => assert.equal(commandVerdict(c), want))
})
