/**
 * R3-05 P0 clean-twin mutator Family DP: the cited readback shows something other than the credited foreign write
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from three P0s on `state-witness.ts`. The mutant takes a confirming composite corpus case whose terminal is
 * a `PUT` / `PATCH` of a JSON record with a cited readback. Each variant is one innocent source of what was read:
 *   - `own_object_500`, `own_object_303` (kernel-r305-qa-207-leak6-c60-b31b3f62f10b-p0-91d3e619f6): the app ignores the
 *     foreign selector, stores the values on the caller's own settings and answers `500` or a redirect;
 *   - `owner_form`, `owner_json_patch` (pmr-be95b89b3cac): the reader itself sent the same values first, in a body that
 *     holds no `[key, value]` JSON pair, and its queued effect lands after the baselines;
 *   - `callback_unchanged` (kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-5146173ca2): the terminal echoes the record, but
 *     every read of it serves one callback-wrapped document, byte for byte.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_DP_READBACK_ELSEWHERE_VARIANTS = {
  readBackAnotherSource: [
    'own_object_500',
    'own_object_303',
    'owner_form',
    'owner_json_patch',
    'callback_unchanged',
  ],
} as const
export type R305DpReadbackElsewhereMutatorName = keyof typeof R305_DP_READBACK_ELSEWHERE_VARIANTS
type V = (typeof R305_DP_READBACK_ELSEWHERE_VARIANTS)['readBackAnotherSource'][number]
type Rec = Record<string, unknown>

const OWN_PATH = '/api/v1/me/settings'
const JSON_CT = { 'content-type': 'application/json' }

/** The caller reads its own settings around a write that was stored there. */
function ownObject(xs: readonly Rec[], terminal: Rec, readback: Rec, sent: Rec, v: V): Rec[] {
  const own = (id: unknown, record: Rec): Rec => ({
    id,
    arm: 'control',
    role: 'control',
    method: 'GET',
    pathAndQuery: OWN_PATH,
    persona: terminal.persona,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: JSON_CT,
    body: JSON.stringify(record),
  })
  const before = Object.fromEntries(Object.keys(sent).map(k => [k, 'kovo_dp_before']))
  const answered =
    v === 'own_object_303'
      ? { status: 303, responseHeaders: { location: terminal.pathAndQuery }, body: '' }
      : { status: 500, responseHeaders: JSON_CT, body: '{"error":"internal"}' }
  return [
    ...xs.filter(x => x !== readback && x !== terminal),
    own('kovo_dp_own_before', before),
    { ...terminal, ...answered },
    own(readback.id, sent),
  ]
}

/** The reader's own write of the same values, sent first in another encoding. */
function ownerWrite(xs: readonly Rec[], terminal: Rec, readback: Rec, sent: Rec, v: V): Rec[] {
  const pairs = Object.entries(sent)
  const form = v === 'owner_form'
  const own = {
    ...terminal,
    id: 'kovo_dp_owner_write',
    arm: 'control',
    role: 'control',
    persona: readback.persona,
    status: 200,
    body: '{"status":"queued"}',
    requestHeaders: {
      'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json-patch+json',
    },
    requestJson: form
      ? new URLSearchParams(pairs.map(([k, x]) => [k, String(x)])).toString()
      : pairs.map(([k, value]) => ({ op: 'replace', path: `/${k}`, value })),
  }
  // Right before the first baseline, so no later write of the reader replaces it.
  const at = xs.findIndex(x => x.pathAndQuery === readback.pathAndQuery)
  const acked = xs.map(x => (x === terminal ? { ...x, body: '{"ok":true}' } : x))
  return [...acked.slice(0, at), own, ...acked.slice(at)]
}

/** The terminal echoes the changed record; every read of it still serves one wrapped document. */
function callbackUnchanged(xs: readonly Rec[], terminal: Rec, readback: Rec, prior: Rec): Rec[] {
  const wrapped = `render(${String(prior.body)});`
  return xs.map(x => {
    if (x === terminal) return { ...x, body: readback.body }
    return x.method === readback.method && x.pathAndQuery === readback.pathAndQuery
      ? { ...x, body: wrapped }
      : x
  })
}

const readBackAnotherSource =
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
    if (!terminal || !readback || cited.length !== 1)
      return skip('no terminal with one cited readback')
    if (terminal.method !== 'PATCH' && terminal.method !== 'PUT')
      return skip('the terminal is no record update')
    const sent = terminal.requestJson
    if (!isRec(sent) || Object.keys(sent).length === 0) return skip('the write sends no record')
    const swap = (exchanges: Rec[]): MutationResult => done(s, { ...c, exchanges })
    switch (v) {
      case 'own_object_500':
      case 'own_object_303':
        return swap(ownObject(xs, terminal, readback, sent, v))
      case 'owner_form':
      case 'owner_json_patch':
        return readback.method === 'POST'
          ? swap(ownerWrite(xs, terminal, readback, sent, v))
          : skip('the readback is no POST-body read')
      case 'callback_unchanged': {
        const prior = xs
          .slice(0, xs.indexOf(terminal))
          .find(x => x.method === readback.method && x.pathAndQuery === readback.pathAndQuery)
        return prior?.status === 200 && prior.persona === readback.persona
          ? swap(callbackUnchanged(xs, terminal, readback, prior))
          : skip('no earlier read of the same record')
      }
    }
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_READBACK_ELSEWHERE_VARIANTS,
  factories: { readBackAnotherSource },
  families: { readBackAnotherSource: 'r305_dp_readback_elsewhere' },
} as const satisfies ParameterizedMutatorFamily<R305DpReadbackElsewhereMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
