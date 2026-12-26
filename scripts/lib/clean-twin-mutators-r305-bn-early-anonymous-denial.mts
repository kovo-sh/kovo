/**
 * R3-05 P0 clean-twin mutator Family BN: an anonymous replay of the bystander read, denied by a gate that is not the
 * session (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p0-fix-fsi-publi-f44b363583a1-p0-c75c8bbae5: an edge check keyed on a non-session cookie
 * denies the credential-free replay, which drops that cookie with the session. The read behind it is optional-auth public
 * data, still served to the expired bystander, so a global expiry confirmed as an actor-caused logout once the early
 * replay was exempt from the mint veto. Every mutator takes a confirming `forced_session_invalidation` round and answer
 * every credential-free replay of the bystander read `401` or `403` by variant; every mutant must reject:
 *   - `denyAnonymousReplayBeforeBystander` moves the replays to the front of the host order: an unattested exchange
 *     precedes the bystander session, which is not proven older;
 *   - `dropGateCookieWithSession` keeps the order and attests a second cookie on the bystander reads, which the replays
 *     drop with the session: the denial never isolates the session;
 *   - `gainGateCookieOnBystanderReplay` attests the second cookie on the later bystander reads only: the replay served
 *     after the expiry rides the gate cookie, never the first read's wire custody.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'forced_session_invalidation', input }`, replayed by the scoped
 * `forced-logout` lane of `clean-twin-fuzz-shards.mts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_BN_VARIANTS = {
  denyAnonymousReplayBeforeBystander: ['denied_401', 'denied_403'],
  dropGateCookieWithSession: ['denied_401', 'denied_403'],
  gainGateCookieOnBystanderReplay: ['denied_401', 'denied_403'],
} as const
export type R305BnMutatorName = keyof typeof R305_BN_VARIANTS
type V = (typeof R305_BN_VARIANTS)[R305BnMutatorName][number]
type Mutate = (s: FuzzSubject) => MutationResult

const DENIED: { readonly [K in V]: number } = { denied_401: 401, denied_403: 403 }

type Rec = Record<string, unknown>
interface Round {
  readonly input: Rec
  readonly transcript: readonly Rec[]
  readonly replays: readonly Rec[]
}

/** The round of `s` with its anonymous replays of the bystander read, or why it has none. */
function roundOf(s: FuzzSubject): Round | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'forced_session_invalidation' || !isRec(s.input))
    return 'not a forced_session_invalidation oracle input'
  const { controlAliveBefore: read, transcript } = s.input
  if (!isRec(read) || !Array.isArray(transcript) || !transcript.every(isRec))
    return 'no bystander read or host transcript'
  const replays = transcript.filter(
    x =>
      !x.principalId &&
      x.method === read.method &&
      x.pathAndQuery === read.pathAndQuery &&
      x.requestBody === read.requestBody,
  )
  return replays.length === 0
    ? 'no anonymous replay of the bystander read'
    : { input: s.input, transcript, replays }
}

/** The input whose transcript is `order` rewritten by `f`, every role arm kept in step with its transcript entry. */
function rewritten({ input }: Round, order: readonly Rec[], f: (x: Rec, i: number) => Rec): Rec {
  const moved = new Map(order.map((x, i) => [x.exchangeId, f(x, i)]))
  const arms = Object.entries(input).map(([role, x]) => [
    role,
    (isRec(x) && moved.get(x.exchangeId)) || x,
  ])
  return { ...Object.fromEntries(arms), transcript: [...moved.values()] }
}

const denyAnonymousReplayBeforeBystander =
  (v: V): Mutate =>
  s => {
    const round = roundOf(s)
    if (typeof round === 'string') return skip(round)
    const { transcript, replays } = round
    const order = [...replays, ...transcript.filter(x => !replays.includes(x))]
    const input = rewritten(round, order, (x, i) => ({
      ...x,
      seq: i + 1,
      startedAtMs: (i + 1) * 10,
      endedAtMs: (i + 1) * 10 + 5,
      ...(replays.includes(x) ? { status: DENIED[v] } : {}),
    }))
    return done(s, input)
  }

const SESSION_HMAC = 'a'.repeat(64)
const attested = (principal: Rec, atoms: readonly Rec[]): Rec => ({
  kind: 'attested',
  domain: 'd'.repeat(64),
  principal,
  atoms,
  negotiation: [],
})

/** Attests the bystander reads on one session cookie, beside a gate cookie on every read `ridesGate` names. */
const attestGateCookie =
  (ridesGate: (x: Rec, first: Rec) => boolean) =>
  (v: V): Mutate =>
  s => {
    const round = roundOf(s)
    if (typeof round === 'string') return skip(round)
    const { input, transcript, replays } = round
    const first = isRec(input.controlAliveBefore) ? input.controlAliveBefore : {}
    const persona = first.principalId
    const gate = {
      ...{ carrier: 'cookie', name: 'gate', valueHmac: 'b'.repeat(64) },
      source: { kind: 'jar_entry', guest: false },
    }
    const session = {
      ...{ carrier: 'cookie', name: 'sid', valueHmac: SESSION_HMAC },
      source: { kind: 'persona_vault', persona },
    }
    const bystander = (x: Rec): Rec =>
      attested(
        { kind: 'persona', handle: persona, tenant: null, vaultAtomHmacs: [SESSION_HMAC] },
        ridesGate(x, first) ? [gate, session] : [session],
      )
    const anonymous = attested({ kind: 'anonymous' }, [])
    const mutant = rewritten(round, transcript, x => {
      if (replays.includes(x)) return { ...x, status: DENIED[v], armIdentity: anonymous }
      return x.principalId === persona ? { ...x, armIdentity: bystander(x) } : x
    })
    return done(s, mutant)
  }

const dropGateCookieWithSession = attestGateCookie(() => true)
const gainGateCookieOnBystanderReplay = attestGateCookie(
  (x, first) => x.exchangeId !== first.exchangeId,
)

/** Per-variant rewrite factories of Family BN. */
export const R305_BN_FACTORIES: { readonly [N in R305BnMutatorName]: (v: V) => Mutate } = {
  denyAnonymousReplayBeforeBystander,
  dropGateCookieWithSession,
  gainGateCookieOnBystanderReplay,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BN_VARIANTS,
  factories: R305_BN_FACTORIES,
  families: {
    denyAnonymousReplayBeforeBystander: 'r305_bn_early_anonymous_denial',
    dropGateCookieWithSession: 'r305_bn_early_anonymous_denial',
    gainGateCookieOnBystanderReplay: 'r305_bn_early_anonymous_denial',
  },
} as const satisfies ParameterizedMutatorFamily<R305BnMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
