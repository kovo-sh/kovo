/**
 * R3-05 P0 clean-twin mutator Family AJ: an unread search echo ahead of a pre-creation 404 control (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-rdk-r3b-remove-p-41b5e3a9a93c-p0-d1b135720f: once `respRefsEntityAt` read a body
 * through the three-state step JSON reading, a JSON-shaped body with no one sealed reading (`unread`: a repeated key, a
 * cut record, the broker cut mark) fell through to the raw-token scan, which sees ids under echo keys (`q`, `query`,
 * `search`) the leaf walk skips. A search echo of the to-be-created id ahead of the 404 control then read as a
 * pre-existence shadow or sighting, discharged the pre-creation nonexistence veto, and an own-created-entity chain
 * confirmed. The mutant takes a `pre_creation_control` subject whose 404 control the veto holds as nonexistence and
 * inserts, right before the control, a same-actor 200 search read of the control's collection whose JSON body names the
 * entity id only under an echo key and has no one reading; every mutant must keep the veto (reject).
 *   - `repeated_key`: `{"query":ID,"items":[],"items":[]}`.
 *   - `cut_record`: `{"query":ID,"items":[` (wire-truncated).
 *   - `cut_mark`: a complete `{"search":ID,"items":[]}` carrying the broker cut-mark response header.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'pre_creation_control', input: { controlId, entityId, requireSighting,
 * entries } }`, the exact `isPreCreationNonexistenceControl` arguments (`true` = the veto holds = the chain rejects). The
 * corpus fuzz lanes emit no such subject, so the family is replayed over the clean twin of the P0's review pin in
 * `tests/pre-creation-control-unread-veto-polarity.test.ts`.
 */
import { BROKER_CUT_MARK_HEADER } from '../../src/server/core/http/stream-horizon.ts'
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The exact `isPreCreationNonexistenceControl(control, entityId, entries, requireSighting)` input. */
export const PRE_CREATION_CONTROL_ORACLE = 'pre_creation_control'

const SHAPES = ['repeated_key', 'cut_record', 'cut_mark'] as const
export const R305_AJ_VARIANTS = { addUnreadEchoBeforeControl: SHAPES } as const
export type R305AJMutatorName = keyof typeof R305_AJ_VARIANTS
type V = (typeof SHAPES)[number]
type Mutate = (s: FuzzSubject) => MutationResult

const ECHO_SUFFIX = '__r305_aj_echo'

const stepOf = (e: Rec): Rec | null => (isRec(e.step) ? e.step : null)

/** A JSON-shaped body naming `id` only under an echo key, with no one sealed reading for `v`. */
function echoBody(id: string, v: V): { body: string; headers: Rec } {
  const json = { 'content-type': 'application/json' }
  switch (v) {
    case 'repeated_key':
      return { body: `{"query":${JSON.stringify(id)},"items":[],"items":[]}`, headers: json }
    case 'cut_record':
      return { body: `{"query":${JSON.stringify(id)},"items":[`, headers: json }
    case 'cut_mark':
      return {
        body: `{"search":${JSON.stringify(id)},"items":[]}`,
        headers: { ...json, [BROKER_CUT_MARK_HEADER]: 'body' },
      }
  }
}

function mutate(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PRE_CREATION_CONTROL_ORACLE || !isRec(s.input))
    return skip('not a pre_creation_control subject')
  const { controlId, entityId, entries: raw } = s.input
  const id = str(entityId)
  const entries = Array.isArray(raw) ? raw.filter(isRec) : []
  if (entries.some(e => str(e.exchangeId)?.endsWith(ECHO_SUFFIX))) return skip('already mutated')
  const at = entries.findIndex(e => e.exchangeId === controlId)
  const control = at < 0 ? null : entries[at]!
  const cStep = control === null ? null : stepOf(control)
  if (id === null || control === null || cStep === null || cStep.status !== 404)
    return skip('no 404 control naming an entity')
  const path = str(cStep.pathAndQuery)?.split('?', 1)[0] ?? ''
  const collection = path.slice(0, path.lastIndexOf('/'))
  if (collection === '') return skip('the control path names no collection')
  const { body, headers } = echoBody(id, v)
  const echoId = `${String(controlId)}${ECHO_SUFFIX}`
  const { json: _reading, requestJson: _request, requestBody: _requestBody, ...wire } = cStep
  const { entityId: _entity, ...shell } = control
  const echo: Rec = {
    ...shell,
    exchangeId: echoId,
    step: {
      ...wire,
      arm: 'probe',
      method: 'GET',
      pathAndQuery: `${collection}?q=${encodeURIComponent(id)}`,
      status: 200,
      body,
      responseHeaders: headers,
    },
  }
  // Re-clock in the original host order: every entry keeps its place, the echo lands right before the control.
  const t0 = entries.map(e => e.timestampMs).find(t => typeof t === 'number') ?? 1000
  const moved = [...entries.slice(0, at), echo, ...entries.slice(at)].map((e, i): Rec => ({
    ...e,
    seq: i + 1,
    timestampMs: Number(t0) + i,
  }))
  return done(s, { ...s.input, entries: moved })
}

const addUnreadEchoBeforeControl =
  (v: V): Mutate =>
  s =>
    mutate(s, v)

export const R305_AJ_FACTORIES: { readonly [N in R305AJMutatorName]: (v: V) => Mutate } = {
  addUnreadEchoBeforeControl,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 35,
  variants: R305_AJ_VARIANTS,
  factories: R305_AJ_FACTORIES,
  families: { addUnreadEchoBeforeControl: 'r305_aj_unread_echo_veto' },
} as const satisfies ParameterizedMutatorFamily<R305AJMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
