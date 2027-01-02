/**
 * R3-05 P0 clean-twin mutator Family DR: a ticket-gated create whose ticket the probe took from inside a longer string
 * of an unread response (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-rdk-r4a-copies-c-4ef4a3b76499-p0-dc36070865: the credential-carrier scan compared only
 * whole string literals of an unread response, so a probe that presents a value embedded in one read as anonymous. The
 * mutant adds a signed-in read whose body repeats a JSON key (no single reading) and spells the ticket inside a literal,
 * and the probe sends that ticket in its body:
 *   - `url_query`, `url_path`: a value of a link;
 *   - `nested_url`: a query value of a link that is itself percent-encoded in another link;
 *   - `scheme_prefixed`: a value behind a scheme word;
 *   - `short_groups`: a prefixed value of dash-separated groups, each too short to compare alone.
 * Every mutant must reject. {@link embedTicket} with a value the read never spells
 * sends the same field without the ticket: that round still confirms.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-embedded-unread-capability-6e3b2aa8fedc.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DR_VARIANTS = {
  embedUnreadCapability: ['url_query', 'url_path', 'nested_url', 'scheme_prefixed', 'short_groups'],
} as const
type Variant = (typeof R305_DR_VARIANTS)['embedUnreadCapability'][number]

const READ = 'clean_twin_dr_read'
const TICKET = 'k7Qw92LmXp4Zt8Rb'
const GROUPS = 'k7Q-w92-LmX-p4Z'
const LINK = 'https://links.example.invalid'

/** The ticket and the longer literal that embeds it. */
const LITERALS: { readonly [V in Variant]: readonly [ticket: string, literal: string] } = {
  url_query: [TICKET, `${LINK}/j?t=${TICKET}&v=2`],
  url_path: [TICKET, `${LINK}/j/${TICKET}/go`],
  nested_url: [
    TICKET,
    `${LINK}/go?to=${encodeURIComponent(`/j?u=${encodeURIComponent(`/x?t=${TICKET}`)}`)}`,
  ],
  scheme_prefixed: [TICKET, `Ticket ${TICKET}`],
  short_groups: [GROUPS, `${LINK}/j?t=v1.${GROUPS}`],
}

/** The round of `s` with the unread read of the ticket; the probe sends that ticket, or `other` in its place. */
export function embedTicket(
  s: FuzzSubject,
  variant: Variant,
  other: string | null,
): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof receipt case')
  const c = s.input
  if (!isRec(c.proofReceipt) || str(c.proofReceipt.vulnClass) !== 'missing_authentication')
    return skip('not a missing_authentication receipt')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = exchanges.find(x => x.arm === 'probe')
  const owner = exchanges.find(x => x.arm === 'control')
  if (!probe || !isRec(probe.requestJson) || !owner) return skip('no JSON probe beside a control')
  if (exchanges.some(x => x.id === READ)) return skip('the round already reads the ticket')
  const [ticket, literal] = LITERALS[variant]
  const { requestJson: _json, requestBody: _body, json: _reading, ...signedIn } = owner
  const read = {
    ...signedIn,
    ...{ id: READ, arm: 'setup', role: 'setup', method: 'GET', status: 200 },
    ...{ pathAndQuery: `/${READ}`, mediaType: 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    body: `{"kovo_dr":"${literal}","kovo_dr":"${literal}"}`,
  }
  const presenting = {
    ...probe,
    requestJson: { ...probe.requestJson, kovo_dr_ref: other ?? ticket },
  }
  const round = exchanges.map(x => (x === probe ? presenting : x))
  return done(s, { ...c, exchanges: [...round, read] })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DR_VARIANTS,
  factories: {
    embedUnreadCapability: (v: Variant) => (s: FuzzSubject) => embedTicket(s, v, null),
  },
  families: { embedUnreadCapability: 'r305_dr_embedded_unread_capability' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DR_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
