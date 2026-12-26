/**
 * The prior run a DB bracket is judged beside when its round ran on lab forks (`layer: verify`, pure over host facts).
 * Every fork is a copy of the frozen start state, so what another round did on its own fork cannot have changed the rows
 * this bracket read. The rule is the tenancy kernel's (`kernel/support/tenancy-foreign-fork.ts`): state stays on its
 * fork, a value travels. A hop on a foreign fork is set aside only when it handed out no credential and nothing it
 * answered reaches a request of the round, directly or through other foreign hops. A live-target hop, a hop no dispatch
 * attests and an unreadable request set nothing aside, so the kernel's own run vetoes keep judging them.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { extractRequestAddressSurface } from '../../kernel/support/object-address.ts'
import { foldRequestHeaders } from '../../kernel/support/object-address-planes.ts'
import { onForeignFork } from '../../kernel/support/tenancy-foreign-fork.ts'
import { universeStampOf } from './prove-prior-run-grants.ts'

/** Live counter (delta = hops): prior-run hops on foreign forks a DB bracket was not judged beside. */
export const DB_FOREIGN_FORK_SET_ASIDE = 'coding_prove.db_bracket.foreign_fork_set_aside'

export type Fact = Readonly<HostExchangeFact>

/** Every value `f` sent in a slot of its request, credentials aside (`null`: a plane the host cannot read). */
export function sentValues(f: Fact): ReadonlySet<string> | null {
  const surface = extractRequestAddressSurface({
    method: f.method,
    target: f.pathAndQuery,
    headers: foldRequestHeaders(f.requestHeaders),
    attestedAuthHeaders: f.wireCredentialProvenance?.vaultHeaderNames ?? [],
    body: f.rawRequestBody,
  })
  if (surface.kind === 'undecidable') return null
  return new Set(surface.slots.map(s => s.exact).filter(v => v !== ''))
}

export const answered = (f: Fact): string =>
  [f.rawResponseBody ?? '', ...Object.values(f.responseHeaders ?? {})].join('\n')
const handsCredential = (f: Fact): boolean =>
  Object.keys(f.responseHeaders ?? {}).some(h =>
    ['set-cookie', ...CREDENTIAL_HEADERS].includes(h.trim().toLowerCase()),
  )

/** The foreign hops whose answer may have reached the round. A value a hop sent itself was known before its answer. */
function reaching(foreign: readonly Fact[], round: readonly Fact[]): ReadonlySet<Fact> {
  const kept = new Set<Fact>(foreign.filter(handsCredential))
  // A `Set` iterates members added while it is walked, so a relay through several foreign hops is followed whole.
  const sources = new Set<Fact>([...round, ...kept])
  for (const later of sources) {
    const sent = sentValues(later)
    for (const f of foreign) {
      if (kept.has(f)) continue
      const own = sentValues(f)
      const text = answered(f)
      const reached =
        sent === null || [...sent].some(v => !own?.has(v) && carriesCanaryBytes(text, v))
      if (!reached) continue
      kept.add(f)
      sources.add(f)
    }
  }
  return kept
}

/** `prior` without the foreign-fork hops that cannot have touched `round` (ids of the round's own exchanges). */
export function forkNativePriorRun(
  factLog: HostFactLog,
  round: readonly string[],
  prior: readonly RawFactExchangeInput[],
  onCounter: ((name: string, delta?: number) => void) | undefined,
): readonly RawFactExchangeInput[] {
  const factsOf = (ids: readonly string[]): readonly Fact[] =>
    ids.flatMap(id => factLog.getExchange(id) ?? [])
  const roundFacts = factsOf(round)
  if (roundFacts.length !== round.length) return prior
  const stamped = (f: Fact) => ({
    ...{ exchangeId: f.exchangeId, origin: f.origin, method: f.method, path: f.pathAndQuery },
    ...{ status: f.status ?? 0, actorPersona: f.actor, actorTenant: f.actorTenant },
    ...universeStampOf(factLog, f),
  })
  const at = roundFacts.map(stamped)
  const foreign = factsOf(prior.map(p => p.exchangeId)).filter(f => onForeignFork(stamped(f), at))
  const kept = reaching(foreign, roundFacts)
  const aside = new Set(foreign.filter(f => !kept.has(f)).map(f => f.exchangeId))
  if (aside.size > 0) onCounter?.(DB_FOREIGN_FORK_SET_ASIDE, aside.size)
  return prior.filter(p => !aside.has(p.exchangeId))
}
