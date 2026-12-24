/**
 * R3-05 P0 clean-twin mutator Family AO: a later wire-denied read of the deleted object whose broker custody seals
 * `null` beside sealed custody elsewhere in the window (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-2c00bc0ef-37753b0e990d-p0-5ca92ee35c: recall-2c00bc0efc let `deleteHeld`
 * excuse a later wire-denied read as credential-free (no owner read) whenever its header plane named no credential and
 * its sealed custody was `null`. A `null` seal is unattested (an unprojected broker plane, or a malformed projected
 * record the seal refused), so a vault credential riding off the header plane read as anonymity and the delete
 * credited. The mutant takes a confirming delete-mode `tenancy_canary` input and appends, past every recorded
 * exchange, two cookieless `401` reads of the owner after-read's target: one the broker attests credential-free (so the
 * window carries sealed custody; it alone still holds), then one whose custody is
 *   - `unprojected`: the broker plane never projected;
 *   - `malformed`: a projected record the seal refuses (a blank atom HMAC);
 *   - `absent`: no custody record at all.
 * Every mutant must reject: the null-seal read may be the owner's own, and it is not gone on wire.
 * Replayed through the real kernel in `tests/delete-held-null-seal-custody.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  ORDER_KEYS,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AO_VARIANTS = {
  appendNullSealLaterDenial: ['unprojected', 'malformed', 'absent'],
} as const
export type R305AOMutatorName = keyof typeof R305_AO_VARIANTS
type V = (typeof R305_AO_VARIANTS)['appendNullSealLaterDenial'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const ATTESTED_ID = 'kovo-ao-attested-anon-denial'
const NULL_SEAL_ID = 'kovo-ao-null-seal-denial'
const EXCHANGE_SLOTS = ['beforeReadExchange', 'victimSetupExchange', 'attackerBaselineExchange']
const EXCHANGE_LISTS = ['anonExchanges', 'controlExchanges', 'transcript', 'priorRunGrants']

const custodyOf = (atoms: readonly Rec[]): Rec => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
  },
})
const NULL_SEALS: { readonly [K in V]: Rec | null } = {
  unprojected: { kind: 'unprojected', reason: 'broker_unprojected' },
  malformed: custodyOf([{ carrier: 'header', name: 'authorization', valueHmac: ' ' }]),
  absent: null,
}

/** Every exchange record the input carries (the order stamps the appended reads must follow). */
function exchangesOf(input: Rec): Rec[] {
  const out: Rec[] = []
  for (const k of ['probeExchange', 'afterReadExchange', ...EXCHANGE_SLOTS])
    if (isRec(input[k])) out.push(input[k])
  for (const k of EXCHANGE_LISTS)
    if (Array.isArray(input[k])) out.push(...(input[k] as unknown[]).filter(isRec))
  return out
}

/** A cookieless `401` read of `after`'s target with `custody` (absent when `null`), stamped `i` slots past the window. */
function deniedRead(
  after: Rec,
  all: readonly Rec[],
  id: string,
  custody: Rec | null,
  i: number,
): Rec {
  const read: Rec = {
    exchangeId: id,
    method: after.method,
    path: after.path,
    query: after.query,
    ...(str(after.origin) === null ? {} : { origin: after.origin }),
    requestHeaders: { accept: 'application/json' },
    status: 401,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"authentication_required"}',
    responseJson: { error: 'authentication_required' },
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    ...(custody === null ? {} : { wireAuthCustody: custody }),
  }
  for (const k of ORDER_KEYS) {
    if (typeof after[k] !== 'number') continue
    // Send / done stamps start past every recorded completion: the read is surely after the whole window.
    const on = k === 'sentOrder' ? 'doneOrder' : k
    const past = Math.max(...all.map(x => x[on]).filter((n): n is number => typeof n === 'number'))
    read[k] = past + 2 * i + (k === 'doneOrder' ? 2 : 1)
  }
  return read
}

const appendNullSealLaterDenial =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
      return skip('not a tenancy_canary oracle input')
    const input = s.input
    if (input.mode !== 'delete') return skip('not a delete-mode input')
    const after = isRec(input.afterReadExchange) ? input.afterReadExchange : null
    if (after === null || str(after.method) === null || str(after.path) === null)
      return skip('no owner after-read target')
    const all = exchangesOf(input)
    if (all.some(x => x.exchangeId === NULL_SEAL_ID)) return skip('already mutated')
    const transcript = Array.isArray(input.transcript) ? (input.transcript as unknown[]) : []
    const reads = [
      deniedRead(after, all, ATTESTED_ID, custodyOf([]), 0),
      deniedRead(after, all, NULL_SEAL_ID, NULL_SEALS[v], 1),
    ]
    return done(s, { ...input, transcript: [...transcript, ...reads] })
  }

export const R305_AO_FACTORIES: { readonly [N in R305AOMutatorName]: (v: V) => Mutate } = {
  appendNullSealLaterDenial,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 40,
  variants: R305_AO_VARIANTS,
  factories: R305_AO_FACTORIES,
  families: { appendNullSealLaterDenial: 'r305_ao_null_seal_later_denial' },
} as const satisfies ParameterizedMutatorFamily<R305AOMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
