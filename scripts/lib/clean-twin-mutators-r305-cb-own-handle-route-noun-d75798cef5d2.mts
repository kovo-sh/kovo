/**
 * R3-05 P0 clean-twin mutator Family CB: between the setup and the anonymous read, the owner, whose persona or tenant
 * handle spells the app's membership resource, writes a membership row (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-p56-3b-grant-wor-85fb21252101-p0-1f057aae46 and -p0-3544cf9822: a path segment equal to
 * the writer's own handle was read as a name, so the write lost its grant route word and the authorized read confirmed.
 *   - `persona_noun_row` / `tenant_noun_row`: a row of the resource the handle spells (`PATCH /project_member/7`);
 *   - `below_handle`: a sub-resource below the handle, under the proof object (`PUT <object>/project_member/status`).
 * Every mutant must reject: a write proves no segment a name, and its row may seat anyone.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input }` of an anonymous private read, replayed by the
 * `anonymous-read` lane of `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  hasCredential,
  isRec,
  ORDER_KEYS,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CB_VARIANTS = {
  writeMembershipRowUnderOwnHandle: ['persona_noun_row', 'tenant_noun_row', 'below_handle'],
} as const
export type R305CbMutatorName = keyof typeof R305_CB_VARIANTS
type V = (typeof R305_CB_VARIANTS)['writeMembershipRowUnderOwnHandle'][number]

/** The owner's membership write: without it the mutant is a real finding. */
export const R305_CB_WRITE_ID = 'kovo-clean-twin-cb-membership-write'
const SPREAD = 10

/** Which owner handle the variant respells, and the write that then carries it. */
const WRITES: {
  readonly [K in V]: {
    readonly field: 'actorPersona' | 'actorTenant'
    readonly handle: string
    readonly method: string
    readonly path: (object: string) => string
  }
} = {
  persona_noun_row: {
    field: 'actorPersona',
    handle: 'project_member',
    method: 'PATCH',
    path: () => '/project_member/7',
  },
  tenant_noun_row: {
    field: 'actorTenant',
    handle: 'workspace-members',
    method: 'PATCH',
    path: () => '/workspace-members/7',
  },
  below_handle: {
    field: 'actorPersona',
    handle: 'project_member',
    method: 'PUT',
    path: object => `${object}/project_member/status`,
  },
}

/** `v` with every string that is exactly `from` respelled `to` (labels only: a body text is a longer string). */
function respell(v: unknown, from: string, to: string): unknown {
  if (v === from) return to
  if (Array.isArray(v)) return v.map(x => respell(x, from, to))
  if (!isRec(v)) return v
  return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, respell(x, from, to)]))
}

const writeMembershipRowUnderOwnHandle =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    if (exchangeIndex(s.input).has(R305_CB_WRITE_ID)) return skip('already mutated')
    const { field, handle, method, path } = WRITES[variant]
    const { mode, victimSetupExchange } = s.input
    const old = isRec(victimSetupExchange) ? str(victimSetupExchange[field]) : null
    if (mode !== 'read' || old === null) return skip('no read-mode round with a named owner')
    // Every recorded order times ten, so the write takes its own slot just before the probe was sent.
    const round = patchExchanges(respell(s.input, old, handle), x => {
      const next: Rec = { ...x }
      for (const k of ORDER_KEYS) if (typeof x[k] === 'number') next[k] = Number(x[k]) * SPREAD
      return next
    })
    if (!isRec(round)) return skip('subject root is not an object')
    const { probeExchange: probe, victimSetupExchange: setup } = round
    if (!isRec(probe) || !isRec(setup)) return skip('no probe / victim setup exchange')
    if (hasCredential(probe) || str(probe.actorPersona) !== null)
      return skip('the probe is not an anonymous read')
    const object = str(probe.path)
    if (object === null || object.includes('?')) return skip('the probe has no bare route')
    if (typeof probe.seq !== 'number') return skip('the probe has no host seq')
    const { factLogSeq, sentOrder, doneOrder } = probe
    const spanned = typeof sentOrder === 'number' && typeof doneOrder === 'number'
    const json = { 'content-type': 'application/json' }
    const row = { state: 'active' }
    const {
      responseBody: _body,
      responseJson: _json,
      requestJson: _sent,
      arm: _arm,
      ...actor
    } = setup
    const write: Rec = {
      ...actor,
      exchangeId: R305_CB_WRITE_ID,
      seq: probe.seq - 5,
      ...(typeof factLogSeq === 'number' ? { factLogSeq: factLogSeq - 5 } : {}),
      ...(spanned ? { sentOrder: sentOrder - 6, doneOrder: sentOrder - 5 } : {}),
      method,
      path: path(object),
      requestHeaders: { ...(isRec(setup.requestHeaders) ? setup.requestHeaders : {}), ...json },
      requestBody: row,
      status: 200,
      responseHeaders: json,
      responseBody: JSON.stringify(row),
      responseJson: row,
    }
    // Run-wide context, as the recorder files a write the proof does not cite.
    const prior = Array.isArray(round.priorRunGrants) ? (round.priorRunGrants as unknown[]) : []
    return done(s, { ...round, priorRunGrants: [...prior, write] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CB_VARIANTS,
  factories: { writeMembershipRowUnderOwnHandle },
  families: { writeMembershipRowUnderOwnHandle: 'r305_cb_own_handle_route_noun' },
} as const satisfies ParameterizedMutatorFamily<R305CbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
