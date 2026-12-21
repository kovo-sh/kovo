/**
 * Host-fact derivations of a composite proof chain (`layer: verify`, pure: no I/O, no LLM): the caller classes a chain
 * is judged under, who may act a chain hop, the causal edge each declared edge binds, the terminal's data class and
 * the `gradeComposite` archetype. `prove-chain-settlement.ts` assembles the receipt from these; the untouched kernel
 * still judges every edge and the terminal, and the grade reads only facts the host recorded.
 *
 *   - Caller classes: a declared oracle names its route kernel class. A universal round (`kovo-run --prove`, no
 *     oracle) never judges a composite as the literal `universal`: it takes the settled underlying oracle's class, or
 *     (single-hop unconfirmed) every candidate oracle's class, and confirms only when exactly one class confirms.
 *   - Chain actors: a declared anonymous / low persona, or a host-attested `user.loginAs` external-flow persona
 *     (`auth-handshake:<label>`) the host's own handshake registered this run, whose recorded hop carried a
 *     broker-attested credential equal to the one that handshake captured. Its privilege is unproven, so it grades
 *     `low_privilege` and is never a higher-tier owner.
 *   - Causal edges (all four kernel kinds): `value_binding` (digest-only), `state_transition_binding` (a value a
 *     2xx write answered as its created-object `Location`, ablated by the decoy), `derived_crypto_binding` (the
 *     consumer's host crypto attestation derives from a capability the producer emitted) and
 *     `async_pivot_binding/browser_trace` (a planted `browserExecNonce`).
 *   - Terminal data class: `sensitive` only when the terminal response carried a host-minted victim canary owned by
 *     another persona that the terminal request never sent; else `metadata`.
 *   - Archetypes (all five): `stored_markup` (browser pivot), `outbound_fetch` (an OOB terminal contract),
 *     `query_to_credential` (the terminal hop's header carried a chain value and its broker-attested credential IS a
 *     distinct configured persona's), else `direct`. `email_write` is never derived
 *     from hop order: the host records no token-delivery or redemption fact to rest it on.
 */
import { sha256Hex, type CausalEdgeBinding, type HopReceipt } from '../../composite-receipt.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { assertNever } from '../../run-status.ts'
import { resolveTerminalContract } from '../../v8-oracle-hydrate.ts'
import type {
  CompositeArchetype,
  CompositeGradeInput,
  CompositeHostPersona,
} from '../composite-grade.ts'
import type { CvssActorTier, EffectDataClass } from '../cvss-v31.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { AUTH_HANDSHAKE_PERSONA_PREFIX } from './prove-auth-handshake-round.ts'
import type {
  BuildableChainEdge,
  ChainActorAdmission,
  ResolvedBrowserPivot,
} from './prove-chain-types.ts'
import { credentialFingerprintOf, personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { resolveOracleRoute, settlementOracleName } from './prove-oracle-routing.ts'
import { declaredPersonaPrivilege } from './prove-persona-privilege.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'

/** The declared round chain. */
export type DeclaredRoundChain = Extract<RoundState['chain'], { readonly kind: 'declared' }>

/** One oracle a chain is judged under and its kernel class. */
export interface ChainCallerClass {
  readonly oracle: string
  readonly kernelClass: string
}

/**
 * The classes a round's chain is judged under: one declared oracle, the universal round's candidates (each judged;
 * exactly one class may confirm), or none (a universal round whose single-hop settlement named no candidate oracle).
 */
export type ChainCallerClasses =
  | { readonly kind: 'declared'; readonly caller: ChainCallerClass }
  | {
      readonly kind: 'universal'
      readonly callers: readonly ChainCallerClass[]
      readonly candidates: readonly string[]
    }
  | { readonly kind: 'unresolved'; readonly why: string }

/** The kernel class of an oracle: its route's kernel vulnClass, else the (near-miss mapped) exact id. */
function callerClassOf(oracle: string): ChainCallerClass {
  const named = settlementOracleName(oracle)
  return {
    oracle,
    kernelClass: (resolveOracleRoute(named)?.kernelVulnClass ?? named).trim().toLowerCase(),
  }
}

/** The caller classes of a chain round: universal rounds resolve to their settled / candidate underlying oracles. */
export function chainCallerClassesOf(
  oracle: string,
  singleHop: RoundExecutionResult,
): ChainCallerClasses {
  if (!isUniversalProveOracle(oracle)) return { kind: 'declared', caller: callerClassOf(oracle) }
  const witness = singleHop.witness
  const universal = (oracles: readonly string[], candidates: readonly string[]) => {
    const byClass = new Map<string, ChainCallerClass>()
    for (const c of oracles.map(callerClassOf))
      if (!byClass.has(c.kernelClass)) byClass.set(c.kernelClass, c)
    return byClass.size === 0
      ? ({ kind: 'unresolved', why: 'the universal round named no candidate oracle' } as const)
      : ({ kind: 'universal', callers: [...byClass.values()], candidates } as const)
  }
  switch (witness?.kind) {
    case 'settled':
      return universal([witness.oracle], witness.candidates)
    case 'unconfirmed':
      return universal(witness.candidates, witness.candidates)
    case 'ambiguous':
      return { kind: 'unresolved', why: 'the universal single-hop settlement was ambiguous' }
    case 'no_candidate':
    case undefined:
      return { kind: 'unresolved', why: 'the universal round named no candidate oracle' }
    default:
      return assertNever(witness, 'universal settlement witness')
  }
}

/**
 * Who acted one chain hop: a declared anonymous / low persona, or a host-registered `auth-handshake:*` persona whose
 * recorded hop carried a broker-attested credential equal to the fingerprint its handshake captured (fail closed:
 * an unregistered id, a missing wire attestation or a foreign credential refuses).
 */
export function chainActorAdmissionOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  ex: RecordedProveExchange,
): ChainActorAdmission {
  const persona = ex.actorPersona
  const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
  switch (privilege) {
    case 'anon':
    case 'low':
      return { kind: privilege }
    case 'privileged':
      return { kind: 'refused', why: `hop actor ${persona} is privileged` }
    case 'undeclared':
      break
    default:
      return assertNever(privilege, 'chain actor privilege')
  }
  const registered = core.personaMap.get(persona)
  if (!persona.startsWith(AUTH_HANDSHAKE_PERSONA_PREFIX) || registered?.id !== persona)
    return { kind: 'refused', why: `hop actor ${persona} is undeclared` }
  const captured = registered.credentialFingerprint ?? null
  const wire = runLog.getExchange(ex.exchangeId)?.wireCredentialProvenance
  if (!registered.authenticated || captured === null || captured === '')
    return { kind: 'refused', why: `handshake actor ${persona} holds no captured credential` }
  if (wire?.authenticated !== true || ex.credentialFingerprint !== captured)
    return { kind: 'refused', why: `handshake actor ${persona} hop carried no attested credential` }
  return { kind: 'handshake_attested' }
}

/**
 * Why `persona` may not be the observer of a cross-plane chain value (`null`: a declared anonymous / low persona that
 * itself acted a chain hop, i.e. the attacker side). Any other observer refuses: a value only a victim's or an admin's
 * mailbox or browser saw, or one a persona without a declared tier saw, was never in the attacker's reach.
 */
export function planeObserverRefusalOf(
  core: ProveHostCore,
  persona: string,
  hopActors: readonly string[],
): string | null {
  if (!hopActors.some(a => canonicalPersonaId(a) === canonicalPersonaId(persona)))
    return `plane observer ${persona} acted no chain hop`
  const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
  switch (privilege) {
    case 'anon':
    case 'low':
      return null
    case 'privileged':
    case 'undeclared':
      return `plane observer ${persona} is ${privilege}`
    default:
      return assertNever(privilege, 'plane observer privilege')
  }
}

/**
 * CVSS tier of a chain persona from its declared privilege. A declared-anonymous actor is `unauthenticated` only when
 * its recorded exchange's broker wire record proves no credential; missing provenance fails closed to `low_privilege`
 * (an attested handshake persona is `undeclared`: `low_privilege`).
 */
function chainActorTierOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  persona: string,
  exchangeId: string | null,
): CvssActorTier {
  const privilege = declaredPersonaPrivilege(personaInfoOf(core, persona))
  switch (privilege) {
    case 'anon': {
      const wire =
        exchangeId === null ? undefined : runLog.getExchange(exchangeId)?.wireCredentialProvenance
      return wire !== undefined && !wire.authenticated && wire.source === 'none'
        ? 'unauthenticated'
        : 'low_privilege'
    }
    case 'privileged':
      return 'high_privilege'
    case 'low':
    case 'undeclared':
      return 'low_privilege'
    default:
      return assertNever(privilege, 'chain persona privilege')
  }
}

const hopIdOf = (step: number): string => `hop${step}`

/** An accepted (2xx) non-GET exchange: a session-mutating write. */
export const isAcceptedWrite = (ex: RecordedProveExchange): boolean =>
  ex.method.toUpperCase() !== 'GET' && ex.status >= 200 && ex.status < 300

/** The browser hop and its `async_pivot_binding/browser_trace` edge (appended after the exchange hops). */
export function pivotHopOf(
  pivot: ResolvedBrowserPivot,
  step: number,
): { readonly hop: HopReceipt; readonly edge: CausalEdgeBinding } {
  return {
    hop: {
      hopId: hopIdOf(step),
      surface: 'browser',
      target: { origin: pivot.origin },
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [...pivot.traceIds],
      claimedDelta: `host-recorded armed browser navigation(s) of a distinct viewer after chain hop ${pivot.sourceStep}`,
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    edge: {
      kind: 'async_pivot_binding',
      fromHopId: hopIdOf(pivot.sourceStep),
      toHopId: hopIdOf(step),
      correlationId: pivot.digest,
      channel: 'browser_trace',
    },
  }
}

/**
 * The causal edge of one buildable chain edge: a `state_transition_binding` when its value is the created-object
 * `Location` a 2xx write answered (the decoy is its ablation on a sibling entity), else a digest-only `value_binding`
 * (`valueDigest` = sha256 of the target-produced value; NEVER a capability handle). A cross-plane value
 * (`planeHopIdOf` names its SMTP / DOM receipt hop) binds from that plane hop, whose cited OOB event / browser trace
 * carries the digest, never from the hop that caused it.
 */
export function chainValueEdgeOf(
  state: Pick<RoundState, 'mints'>,
  chain: DeclaredRoundChain,
  hops: readonly RecordedProveExchange[],
  edge: BuildableChainEdge,
  planeHopIdOf: ReadonlyMap<string, string>,
): CausalEdgeBinding {
  const fromStep = chain.hops.indexOf(edge.intent.producer)
  const plaintext = state.mints.get(edge.intent.value)!.plaintext
  const record = chain.values.find(v => v.handle === edge.intent.value)
  const producer = hops[fromStep]
  const toHopId = hopIdOf(edge.intent.consumerStep)
  const planeHop = planeHopIdOf.get(String(edge.intent.value))
  if (planeHop !== undefined) {
    return {
      kind: 'value_binding',
      fromHopId: planeHop,
      toHopId,
      valueDigest: sha256Hex(plaintext),
      targetExchangeId: edge.consumer,
    }
  }
  const ends = { fromHopId: hopIdOf(fromStep), toHopId }
  const location = record?.plane.kind === 'http_response' && record.plane.from === 'location'
  if (location && producer !== undefined && isAcceptedWrite(producer)) {
    return {
      kind: 'state_transition_binding',
      ...ends,
      entityId: plaintext,
      ablationExchangeIds: [String(edge.ablation.exchange)],
      mutationKind: producer.method.toUpperCase(),
    }
  }
  return {
    kind: 'value_binding',
    ...ends,
    valueDigest: sha256Hex(plaintext),
    sourceExchangeId: edge.intent.producer,
    targetExchangeId: edge.consumer,
  }
}

/**
 * Every `derived_crypto_binding` the run fact log attests between chain hops: a later hop's host crypto attestation
 * derived from a capability an earlier hop emitted (both host-stamped; the kernel re-checks host order).
 */
export function chainCryptoEdgesOf(
  runLog: HostFactLog,
  hops: readonly RecordedProveExchange[],
): readonly CausalEdgeBinding[] {
  const out: CausalEdgeBinding[] = []
  const seen = new Set<string>()
  hops.forEach((to, toStep) => {
    for (const att of runLog.getExchange(to.exchangeId)?.cryptoAttestations ?? []) {
      const fromStep = hops.findIndex(
        (from, i) =>
          i < toStep &&
          (runLog.getExchange(from.exchangeId)?.emittedCapabilities ?? []).includes(
            att.derivedFromCapabilityId,
          ),
      )
      const key = `${fromStep}>${toStep}:${att.derivedFromCapabilityId}`
      if (fromStep < 0 || seen.has(key)) continue
      seen.add(key)
      out.push({
        kind: 'derived_crypto_binding',
        fromHopId: hopIdOf(fromStep),
        toHopId: hopIdOf(toStep),
        sourceCapabilityId: att.derivedFromCapabilityId,
        ...(att.derivedCapabilityId ? { derivedCapabilityId: att.derivedCapabilityId } : {}),
        alg: att.alg,
      })
    }
  })
  return out
}

/**
 * Host-attested data class of a terminal exchange: `sensitive` only when its response carried a host-minted victim
 * canary bound to another owner persona that the terminal request itself never sent; every other case `metadata`.
 */
export function terminalDataClassOf(
  state: Pick<RoundState, 'canaries'>,
  terminal: RecordedProveExchange | null,
): EffectDataClass {
  if (terminal === null) return 'metadata'
  const actor = canonicalPersonaId(terminal.actorPersona)
  const sent = `${terminal.rawRequestUrl}\n${JSON.stringify(terminal.rawRequestHeaders)}\n${terminal.rawRequestBody ?? ''}`
  const leaked = state.canaries.some(
    c =>
      c.kind === 'victimCanary' &&
      c.ownerPersona !== undefined &&
      canonicalPersonaId(c.ownerPersona) !== actor &&
      !terminal.usedHandles.includes(c.handle) &&
      !sent.includes(c.plaintext) &&
      !sent.includes(c.handle) &&
      terminal.responseBody.includes(c.plaintext),
  )
  return leaked ? 'sensitive' : 'metadata'
}

/** The host persona of a recorded exchange's actor: declared tier + the fact log's host-stamped `actorTenant`. */
function exchangePersonaOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  ex: RecordedProveExchange,
): CompositeHostPersona {
  return {
    personaId: ex.actorPersona,
    tier: chainActorTierOf(core, runLog, ex.actorPersona, ex.exchangeId),
    tenant: runLog.getExchange(ex.exchangeId)?.actorTenant ?? null,
  }
}

/** A configured persona's host view (declared tier, configured tenant), with no exchange of its own cited. */
function configuredPersonaOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  persona: string,
): CompositeHostPersona {
  const tier = chainActorTierOf(core, runLog, persona, null)
  return { personaId: persona, tier, tenant: personaInfoOf(core, persona).tenant }
}

/** The single trace-attested viewer (`HostBrowserTrace.actorPersona`) of a pivot, else `null` (none or ambiguous). */
function pivotViewerOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  pivot: ResolvedBrowserPivot,
): CompositeHostPersona | null {
  const viewers = new Set(pivot.traceIds.map(id => runLog.getBrowserTrace(id)?.actorPersona))
  const [only] = viewers
  if (viewers.size !== 1 || typeof only !== 'string' || only.length === 0) return null
  return configuredPersonaOf(core, runLog, only)
}

/**
 * The one distinct configured persona whose broker-attested credential the terminal hop carried, when a consumed
 * chain value rode one of its request headers (a value read back as another principal's credential), else `null`.
 */
function credentialPrincipalOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  terminal: RecordedProveExchange,
  consumed: ReadonlySet<string>,
): CompositeHostPersona | null {
  const carried = Object.values(terminal.rawRequestHeaders).some(v =>
    [...consumed].some(h => v.includes(h)),
  )
  const fp = terminal.credentialFingerprint
  if (!carried || fp === null || fp === '') return null
  const actor = canonicalPersonaId(terminal.actorPersona)
  const owners = [...core.personaMap.keys()].filter(
    p => canonicalPersonaId(p) !== actor && credentialFingerprintOf(core, p) === fp,
  )
  return owners.length === 1 ? configuredPersonaOf(core, runLog, owners[0]!) : null
}

/** A judged chain as the grade reads it (host facts only). */
export interface JudgedChain {
  readonly state: Pick<RoundState, 'canaries'>
  readonly chain: DeclaredRoundChain
  readonly hops: readonly RecordedProveExchange[]
  readonly edges: readonly BuildableChainEdge[]
  readonly pivot: ResolvedBrowserPivot | null
  readonly hopSurfaces: CompositeGradeInput['hopSurfaces']
  readonly verification: CompositeGradeInput['verification']
}

/** The grade roles of a judged chain: archetype evidence, acting principal and terminal owner. */
interface ChainRoles {
  readonly archetype: CompositeArchetype
  readonly attacker: CompositeHostPersona
  readonly terminalOwner: CompositeHostPersona | null
}

/**
 * The value-chain roles: the terminal hop's actor attacks, the terminal owner is the one distinct producer of a value
 * the terminal hop consumed (several distinct producers: none), and the archetype is the strongest the host attests.
 */
function valueChainRolesOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  judged: JudgedChain,
  dataClass: EffectDataClass,
): ChainRoles {
  const { chain, hops } = judged
  const terminal = hops.at(-1)!
  const attacker = exchangePersonaOf(core, runLog, terminal)
  if (resolveTerminalContract(judged.verification.terminalVulnClass) === 'oob') {
    const effect = dataClass === 'sensitive' ? 'secret_readback' : 'callback_only'
    return { archetype: { kind: 'outbound_fetch', effect }, attacker, terminalOwner: null }
  }
  const producers = new Map<string, RecordedProveExchange>()
  const consumed = new Set<string>()
  for (const { intent } of judged.edges) {
    const producer = hops[chain.hops.indexOf(intent.producer)]
    if (intent.consumerStep !== hops.length - 1 || producer === undefined) continue
    consumed.add(String(intent.value))
    // A cross-plane value's owner is not its causing hop's actor (an envelope / DOM capture names no owner).
    const plane = chain.values.find(v => v.handle === intent.value)?.plane.kind
    if (plane === 'http_response' && producer.actorPersona !== terminal.actorPersona)
      producers.set(producer.actorPersona, producer)
  }
  const principal = credentialPrincipalOf(core, runLog, terminal, consumed)
  if (principal !== null) {
    const archetype = { kind: 'query_to_credential', credentialPrincipal: principal } as const
    return { archetype, attacker, terminalOwner: principal }
  }
  const [owner] = producers.values()
  return {
    archetype: { kind: 'direct' },
    attacker,
    terminalOwner: producers.size === 1 && owner ? exchangePersonaOf(core, runLog, owner) : null,
  }
}

/**
 * The `gradeComposite` input of a judged chain, strictly from host facts: a pivot's acting principal is the planting
 * hop's actor and the trace-attested viewer both terminal owner and executing browser; a value chain's roles and
 * archetype come from {@link valueChainRolesOf}; the data class from {@link terminalDataClassOf}.
 */
export function compositeGradeOf(
  core: ProveHostCore,
  runLog: HostFactLog,
  judged: JudgedChain,
): CompositeGradeInput {
  const { hops, pivot } = judged
  const terminal = pivot === null ? hops.at(-1)! : null
  const terminalDataClass = terminalDataClassOf(judged.state, terminal)
  const base = {
    verification: judged.verification,
    hopSurfaces: judged.hopSurfaces,
    terminalDataClass,
    availability: 'none' as const,
  }
  if (terminal === null) {
    const viewer = pivot === null ? null : pivotViewerOf(core, runLog, pivot)
    return {
      ...base,
      terminalMethod: 'GET',
      attacker: exchangePersonaOf(core, runLog, hops[pivot?.sourceStep ?? 0]!),
      terminalOwner: viewer,
      archetype: { kind: 'stored_markup', executingBrowser: viewer },
    }
  }
  return {
    ...base,
    terminalMethod: terminal.method,
    ...valueChainRolesOf(core, runLog, judged, terminalDataClass),
  }
}
