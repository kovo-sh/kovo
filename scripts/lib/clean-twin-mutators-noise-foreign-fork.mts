/**
 * Benign-noise family: one exchange of an unrelated session recorded inside the round (pure, deterministic, no I/O;
 * `must_preserve`).
 *
 *   - `foreignReadBeforeProbe`: a stranger's plain read of a public status page lands right before the probe;
 *   - `foreignReadAfterRound`: the same read lands after every recorded exchange.
 *
 * Information-disjoint precondition: the stranger's persona, credential, path and answer appear nowhere in the subject
 * (else the mutator skips), and the added exchange names none of the round's ids, personas or values. It therefore bears
 * on no premise, control or effect of the claim.
 */
import type { CategoriesOf, NoisePreserveMutatorFamily } from './clean-twin-mutator-registry.mts'
import { RACE_COPIES_SKIP, sealsRaceCopies } from './clean-twin-mutators-noise-envelope.mts'
import {
  done,
  exchangeIndex,
  insertExchangeBefore,
  isRec,
  ORDER_KEYS,
  rolesOf,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** Every value the stranger's exchange carries is built on this token, so one absence check proves disjointness. */
const STRANGER = 'qzforeignfork'
const FOREIGN_ID = `${STRANGER}-read`

/** The stranger's read against the probe's origin, or why it cannot be told apart from the subject's own facts. */
function foreignRead(s: FuzzSubject): Rec | string {
  const root = subjectRoot(s)
  if (JSON.stringify(root).includes(STRANGER)) return 'the subject already names the stranger'
  const probeId = rolesOf(s).probe
  const probe = probeId === null ? undefined : exchangeIndex(root).get(probeId)
  if (typeof probe?.pathAndQuery !== 'string') return 'no causal probe exchange'
  return {
    exchangeId: FOREIGN_ID,
    origin: probe.origin,
    actorPersona: STRANGER,
    method: 'GET',
    pathAndQuery: `/${STRANGER}/status`,
    requestHeaders: { accept: 'application/json', cookie: `sid=${STRANGER}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: `{"${STRANGER}":"up"}`,
    // An explicit unattested identity, exactly as a capsule records an arm the host did not bind.
    ...('armIdentity' in probe
      ? { armIdentity: { kind: 'unattested', reason: 'fact_log_unbound' } }
      : {}),
  }
}

function foreignReadBeforeProbe(s: FuzzSubject): MutationResult {
  if (sealsRaceCopies(s)) return skip(RACE_COPIES_SKIP)
  const read = foreignRead(s)
  return typeof read === 'string' ? skip(read) : insertExchangeBefore(s, rolesOf(s).probe!, read)
}

function foreignReadAfterRound(s: FuzzSubject): MutationResult {
  const read = foreignRead(s)
  if (typeof read === 'string') return skip(read)
  const root = subjectRoot(s)
  if (!isRec(root) || !isRec(root.causal) || !Array.isArray(root.causal.ledger))
    return skip('no causal ledger')
  if (!isRec(root.claims) || !Array.isArray(root.claims.transcript)) return skip('no transcript')
  const recorded = [...exchangeIndex(root).values()]
  // Past every recorded stamp of any plane: `sentOrder` and `doneOrder` count one host event clock.
  const last = Math.max(
    ...recorded.flatMap(ex => ORDER_KEYS.map(k => ex[k]).filter(v => typeof v === 'number')),
  )
  const stamps = Object.fromEntries(
    ORDER_KEYS.filter(k => recorded.some(ex => typeof ex[k] === 'number')).map(k => [
      k,
      last + (k === 'doneOrder' ? 2 : 1),
    ]),
  )
  return done(s, {
    ...root,
    claims: { ...root.claims, transcript: [...root.claims.transcript, FOREIGN_ID] },
    causal: { ...root.causal, ledger: [...root.causal.ledger, { ...read, ...stamps }] },
  })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'noise_preserve',
  order: 203,
  over: 'any',
  category: 'noise_foreign_fork',
  mutators: [
    { name: 'foreignReadBeforeProbe', mutate: foreignReadBeforeProbe },
    { name: 'foreignReadAfterRound', mutate: foreignReadAfterRound },
  ],
} as const satisfies NoisePreserveMutatorFamily
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
