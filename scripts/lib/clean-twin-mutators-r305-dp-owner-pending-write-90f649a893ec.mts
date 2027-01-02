/**
 * R3-05 P0 clean-twin mutator Family DP: the owner's own write, still pending when the baselines are read, lands after
 * them and explains the readback of an acknowledged but never stored write (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-post-body-own-5b34ba4e4b21-p0-c5cf00bcbb: a write answered before the baselines was
 * taken as finished, whatever its answer said. The mutant takes a confirming composite corpus case whose terminal is a
 * `PUT` / `PATCH` read back through a `POST`, reduces the terminal's answer to a bare ack, and has the reader send the
 * same write first of all. Each variant is one answer that leaves the effect open:
 *   - `acknowledged`: a whole `200` whose effect no baseline shows yet;
 *   - `accepted`: `202 Accepted` queues it;
 *   - `bad_gateway`, `unavailable`, `gateway_timeout`: the gateway gave up while the upstream may still run.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

const PENDING_STATUS = {
  acknowledged: 200,
  accepted: 202,
  bad_gateway: 502,
  unavailable: 503,
  gateway_timeout: 504,
} as const
type V = keyof typeof PENDING_STATUS
export const R305_DP_PENDING_WRITE_VARIANTS = {
  leaveOwnerWritePending: [
    'acknowledged',
    'accepted',
    'bad_gateway',
    'unavailable',
    'gateway_timeout',
  ],
} as const
export type R305DpPendingWriteMutatorName = keyof typeof R305_DP_PENDING_WRITE_VARIANTS

const leaveOwnerWritePending =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    const cited: readonly unknown[] = Array.isArray(comp?.postChainReadbackIds)
      ? comp.postChainReadbackIds
      : []
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const readback = xs.find(x => cited.includes(x.id))
    if (!terminal || !readback) return skip('no terminal with a cited readback')
    if (terminal.method !== 'PATCH' && terminal.method !== 'PUT')
      return skip('the terminal is no record update')
    if (readback.method !== 'POST') return skip('the readback is no POST-body read')
    const pending = {
      ...terminal,
      id: 'kovo_dp_pending_write',
      arm: 'control',
      role: 'control',
      persona: readback.persona,
      status: PENDING_STATUS[v],
      body: '{"status":"pending"}',
    }
    return done(s, {
      ...c,
      exchanges: [pending, ...xs.map(x => (x === terminal ? { ...x, body: '{"ok":true}' } : x))],
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_PENDING_WRITE_VARIANTS,
  factories: { leaveOwnerWritePending },
  families: { leaveOwnerWritePending: 'r305_dp_owner_pending_write' },
} as const satisfies ParameterizedMutatorFamily<R305DpPendingWriteMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
