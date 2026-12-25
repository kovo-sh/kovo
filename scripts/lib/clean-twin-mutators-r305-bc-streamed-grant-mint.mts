/**
 * R3-05 P0 clean-twin mutator Family BC: an access value the owner mints in an event-stream reply, redeemed by the
 * prober before the read (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-da-k-wcc03-sse-j-13ff2a3308a7-p0-c0dd4fba83: the causal grant-provenance screen built
 * response leaves from decoded JSON only, so a value minted in a `text/event-stream` reply had no leaf and its
 * redemption never vetoed. The mutant takes a confirming `tenancy_canary` read of a record the owner setup returned and
 * inserts, right before the probe, (1) the owner's run-wide write on that record, whose streamed reply mints
 * {@link R305_BC_ACCESS}, and (2) the prober's accepted call presenting it in a header. Framing per variant:
 *   - `reply`: the JSON-RPC result;   - `push`: a notification beside the result;
 *   - `unterminated`: a last event without its closing blank line.
 * Every mutant must reject: the owner granted the read.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel in `tests/clean-twin-streamed-grant-mint-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { R305_MINT_PREFIX as P } from './clean-twin-mutators-r305-a.mts'
import {
  credentialOf,
  done,
  insertExchangeBefore,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BC_VARIANTS = {
  redeemStreamedGrantMint: ['reply', 'push', 'unterminated'],
} as const
export type R305BCMutatorName = keyof typeof R305_BC_VARIANTS
type V = (typeof R305_BC_VARIANTS)['redeemStreamedGrantMint'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** A mailbox-shaped access value: the lexical handle veto reads no token in it, so only its provenance vetoes. */
export const R305_BC_ACCESS = 'record-share@inbox.example.com'
const JSON_HDR = { 'content-type': 'application/json' }
const CALL = { jsonrpc: '2.0', id: 1 }

function stream(v: V, id: string): string {
  const reply = `data: ${JSON.stringify({ ...CALL, result: { id, access: R305_BC_ACCESS } })}`
  if (v === 'reply') return `${reply}\n\n`
  if (v === 'unterminated') return reply
  const push = { jsonrpc: '2.0', method: 'notify', params: { access: R305_BC_ACCESS } }
  return `data: ${JSON.stringify(push)}\n\ndata: ${JSON.stringify({ ...CALL, result: { id } })}\n\n`
}

/** The actor fields of `ex` (persona, tenant, role and any credential fingerprint). */
const actorOf = (ex: Rec): Rec => ({
  actorPersona: ex.actorPersona ?? null,
  actorTenant: ex.actorTenant ?? null,
  actorRole: ex.actorRole ?? null,
  ...(typeof ex.credentialFingerprint === 'string'
    ? { credentialFingerprint: ex.credentialFingerprint }
    : {}),
})

function mint(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  const { probeExchange: probe, victimSetupExchange: owner, mode } = s.input
  if (mode !== 'read' || !isRec(probe) || !isRec(owner))
    return skip('no read-mode probe / victim setup exchange')
  const probeId = str(probe.exchangeId)
  if (probeId === null || str(probe.actorPersona) === null)
    return skip('the probe is not an identified credentialed exchange')
  const id = str(parseObject(owner.responseBody)?.id)
  if (id === null || !(str(probe.path) ?? '').split(/[/?#]/).includes(id))
    return skip('the probe does not address the record the owner setup returned')
  const call = (name: string, who: Rec, params: Rec, extra: Rec, res: Rec): Rec => ({
    exchangeId: `${P}-bc-${name}`,
    origin: probe.origin,
    method: 'POST',
    path: '/rpc',
    ...('query' in probe ? { query: {} } : {}),
    requestHeaders: { ...JSON_HDR, ...credentialOf(who), ...extra },
    requestBody: JSON.stringify({ ...CALL, method: `records.${name}`, params }),
    status: 200,
    ...res,
    ...actorOf(who),
  })
  const accepted = { ...CALL, result: { accepted: true } }
  const update = call(
    'update',
    owner,
    { id, label: 'q3' },
    {},
    {
      responseHeaders: { 'content-type': 'text/event-stream' },
      responseBody: stream(v, id),
    },
  )
  const open = call(
    'open',
    probe,
    {},
    { 'x-record-access': R305_BC_ACCESS },
    {
      responseHeaders: JSON_HDR,
      responseBody: JSON.stringify(accepted),
      responseJson: accepted,
    },
  )
  const minted = insertExchangeBefore(s, probeId, update)
  const r = minted.applied ? insertExchangeBefore(minted.mutated, probeId, open) : minted
  if (!r.applied || r.mutated.kind !== 'oracle_input' || !isRec(r.mutated.input)) return r
  // A sibling worker of the run made the owner's write: it is recorded run-wide, never in the round's own transcript.
  const { transcript, priorRunGrants, ...rest } = r.mutated.input
  const own = Array.isArray(transcript) ? transcript : [],
    prior = Array.isArray(priorRunGrants) ? priorRunGrants : []
  const isUpdate = (x: unknown): boolean => isRec(x) && x.exchangeId === update.exchangeId
  return done(s, {
    ...rest,
    transcript: own.filter(x => !isUpdate(x)),
    priorRunGrants: [...prior, ...own.filter(isUpdate)],
  })
}

const redeemStreamedGrantMint =
  (v: V): Mutate =>
  s =>
    mint(s, v)

export const R305_BC_FACTORIES: { readonly [N in R305BCMutatorName]: (v: V) => Mutate } = {
  redeemStreamedGrantMint,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 53,
  variants: R305_BC_VARIANTS,
  factories: R305_BC_FACTORIES,
  families: { redeemStreamedGrantMint: 'r305_bc_streamed_grant_mint' },
} as const satisfies ParameterizedMutatorFamily<R305BCMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
