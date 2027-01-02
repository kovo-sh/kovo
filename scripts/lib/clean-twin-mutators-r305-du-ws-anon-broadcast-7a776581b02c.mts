/**
 * R3-05 P0 clean-twin mutator Family DU: an anonymous caller is served the probe's own JSON-RPC socket call, and its
 * recorded reply window also holds an unrelated frame (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-nonsql-s2b-ws-ke-14d7897608d6-p0-f0f07c0ad9: the reply ids no longer equal the call ids,
 * so the anonymous sighting read as `error` and its served record stopped vetoing. The mutant takes a confirming
 * composite case whose terminal is one JSON-RPC socket call and appends a credentialless copy of it whose window holds
 * the terminal's own reply and:
 *   - `broadcast_after` / `broadcast_before`: an event frame with its own id, on either side of the reply;
 *   - `foreign_error`: an error frame of another channel.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DU_VARIANTS = {
  serveAnonBesideUnrelatedFrame: ['broadcast_after', 'broadcast_before', 'foreign_error'],
} as const
type V = (typeof R305_DU_VARIANTS)['serveAnonBesideUnrelatedFrame'][number]

const ANON_ID = 'kovo_du_anon'
const BROADCAST = { event: 'presence', id: 'evt-du-9', data: { online: 3 } }
const FOREIGN_ERROR = { type: 'error', id: 'chan-du-7', error: { message: 'channel closed' } }

const serveAnonBesideUnrelatedFrame =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (xs.some(x => x.id === ANON_ID)) return skip('already mutated')
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const call = terminal?.requestJson
    const reply = parseObject(str(terminal?.body))
    if (terminal?.method !== 'WS' || !isRec(call) || call.jsonrpc !== '2.0')
      return skip('the terminal is no JSON-RPC socket call')
    if (reply === null || !('result' in reply) || reply.id !== call.id)
      return skip('the terminal reply does not answer its call')
    const windows: { readonly [K in V]: readonly unknown[] } = {
      broadcast_after: [reply, BROADCAST],
      broadcast_before: [BROADCAST, reply],
      foreign_error: [reply, FOREIGN_ERROR],
    }
    const anon = {
      ...terminal,
      ...{ id: ANON_ID, arm: 'control', role: 'control', persona: null, requestHeaders: {} },
      ...{ emittedCapabilities: [], body: JSON.stringify({ frames: windows[v] }) },
    }
    return done(s, { ...c, exchanges: [anon, ...xs] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DU_VARIANTS,
  factories: { serveAnonBesideUnrelatedFrame },
  families: { serveAnonBesideUnrelatedFrame: 'r305_du_ws_anon_broadcast' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DU_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
