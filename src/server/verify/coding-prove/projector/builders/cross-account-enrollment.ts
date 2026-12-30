/** Synchronous projection of one recorded enrollment round into the pure kernel and its KIS codec. */
import { headerCI, TRACE_CORRELATION_REQUEST_HEADERS } from '../../../../core/http/header-read.ts'
import { parseWireJsonText } from '../../../../core/json/wire-json.ts'
import type { NonEmptyReadonlyArray } from '../../../../core/ports/arm-identity-port.ts'
import type { WireBindingHmac } from '../../../../core/ports/kernel-host-ports.ts'
import type { CrossAccountEnrollmentInput } from '../../../../kernel/index.ts'
import type {
  ActorLineage,
  AuthMechanism,
  EnrolledCredentialCustody,
  EnrollmentArm,
  EnrollmentArmRef,
  FactorOrigin,
  FactorSession,
  TargetPrivateReadMode,
} from '../../../../kernel/oracles/cross-account-enrollment.ts'
import { isMaskedWireValue } from '../../../../kernel/support/request-credentials.ts'
import { isHighEntropyTenancyCanary } from '../../../../kernel/support/value-provenance.ts'
import { captureScenarioSnapshot } from '../../../replay/kis-extended-capsules.ts'
import type { ProjectorSettle } from '../../oracle-module-contract.ts'
import { roundAuthJarIdOf } from '../../prove-auth-jar-transition.ts'
import { kernelBodySourceOf, kernelWireCoreOf } from '../../prove-exchange-views.ts'
import { roundMintedCanaries, recordedArmIdentityOf } from '../../prove-fact-exchange-views.ts'
import { effectiveProveArgs } from '../../prove-explicit-bindings.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { inferPathTemplate } from '../../prove-round-state.ts'
import { confirmedSettlement, rejectedSettlement } from '../../prove-terminal-evidence.ts'
import type { EnrollmentEvidence } from '../../preparations/cross-account-enrollment.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

const ORACLE = 'cross_account_enrollment'
const isRec = (x: unknown): x is Record<string, unknown> =>
  typeof x === 'object' && x !== null && !Array.isArray(x)
const isNonEmptyStr = (x: unknown): x is string => typeof x === 'string' && x.length > 0
const isRef = (x: unknown): x is EnrollmentArmRef => isRec(x) && isNonEmptyStr(x.exchangeId)
const isRefs = (x: unknown): x is readonly EnrollmentArmRef[] => Array.isArray(x) && x.every(isRef)
const isNonEmptyRefs = (x: unknown): x is NonEmptyReadonlyArray<EnrollmentArmRef> =>
  isRefs(x) && x.length > 0
const isJsonPath = (x: unknown): x is NonEmptyReadonlyArray<string> =>
  Array.isArray(x) && x.length > 0 && x.every(isNonEmptyStr)
const isWireHmac = (x: unknown): x is WireBindingHmac =>
  typeof x === 'string' &&
  x.length === 64 &&
  [...x].every(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))

function sessionOf(raw: unknown): FactorSession | null {
  if (!isRec(raw) || !isRefs(raw.bootstrap) || !isRefs(raw.ceremony) || !isRef(raw.privateRead))
    return null
  return { bootstrap: raw.bootstrap, ceremony: raw.ceremony, privateRead: raw.privateRead }
}

function lineageOf(raw: unknown): ActorLineage | null {
  if (!isRec(raw)) return null
  if (raw.kind === 'credential_free') return { kind: 'credential_free' }
  if (
    raw.kind === 'jar_registered' &&
    isNonEmptyStr(raw.freshIdentifierMint) &&
    isNonEmptyRefs(raw.registrationHops) &&
    isRef(raw.actorMe)
  )
    return {
      kind: 'jar_registered',
      freshIdentifierMint: raw.freshIdentifierMint,
      registrationHops: raw.registrationHops,
      actorMe: raw.actorMe,
    }
  return null
}

function factorOf(raw: unknown): FactorOrigin | null {
  if (!isRec(raw)) return null
  if (raw.kind === 'holder_supplied') {
    const pre = sessionOf(raw.preEnrollmentRefused)
    if (isJsonPath(raw.factorLeaf) && isNonEmptyStr(raw.hostMintedKeyFingerprint) && pre !== null)
      return {
        kind: 'holder_supplied',
        factorLeaf: raw.factorLeaf,
        hostMintedKeyFingerprint: raw.hostMintedKeyFingerprint,
        preEnrollmentRefused: pre,
      }
  }
  if (raw.kind === 'issuer_served') {
    const decoy = sessionOf(raw.postEnrollmentDecoy)
    if (isJsonPath(raw.credentialPath) && decoy !== null)
      return {
        kind: 'issuer_served',
        credentialPath: raw.credentialPath,
        postEnrollmentDecoy: decoy,
      }
  }
  return null
}

function mechanismOf(raw: unknown): AuthMechanism | null {
  if (!isRec(raw)) return null
  if (raw.kind === 'ceremony_exchanged') {
    const decoy = sessionOf(raw.decoyCeremony)
    if (isNonEmptyRefs(raw.ceremony) && decoy !== null)
      return { kind: 'ceremony_exchanged', ceremony: raw.ceremony, decoyCeremony: decoy }
  }
  if (
    raw.kind === 'direct_presented' &&
    isNonEmptyStr(raw.headerName) &&
    isNonEmptyStr(raw.brokerDerivedDecoyDigest)
  )
    return {
      kind: 'direct_presented',
      headerName: raw.headerName,
      brokerDerivedDecoyDigest: raw.brokerDerivedDecoyDigest,
    }
  if (raw.kind === 'holder_presented') {
    const decoy = sessionOf(raw.postEnrollmentDecoy)
    if (
      isNonEmptyStr(raw.headerName) &&
      isNonEmptyStr(raw.brokerDerivedDecoyDigest) &&
      decoy !== null
    )
      return {
        kind: 'holder_presented',
        headerName: raw.headerName,
        brokerDerivedDecoyDigest: raw.brokerDerivedDecoyDigest,
        postEnrollmentDecoy: decoy,
      }
  }
  return null
}

function custodyOf(raw: unknown): EnrolledCredentialCustody | null {
  if (!isRec(raw)) return null
  if (
    raw.kind === 'cookie_jar_transition' &&
    Array.isArray(raw.mintedCookieHmacs) &&
    raw.mintedCookieHmacs.length > 0 &&
    raw.mintedCookieHmacs.every(isWireHmac) &&
    typeof raw.ceremonyCarriedVaultSecret === 'boolean'
  ) {
    const [first, ...rest] = raw.mintedCookieHmacs
    return {
      kind: 'cookie_jar_transition',
      mintedCookieHmacs: [first!, ...rest],
      ceremonyCarriedVaultSecret: raw.ceremonyCarriedVaultSecret,
    }
  }
  if (
    raw.kind === 'header_token' &&
    isNonEmptyStr(raw.headerName) &&
    isNonEmptyStr(raw.tokenDigestSha256)
  )
    return {
      kind: 'header_token',
      headerName: raw.headerName,
      tokenDigestSha256: raw.tokenDigestSha256,
    }
  return null
}

function readModeOf(raw: unknown): TargetPrivateReadMode | null {
  if (!isRec(raw)) return null
  if (raw.kind === 'object_denied') return { kind: 'object_denied' }
  if (raw.kind === 'self_isolated') return { kind: 'self_isolated' }
  return null
}

type EnrollmentClaim = Pick<
  CrossAccountEnrollmentInput,
  | 'targetName'
  | 'lineage'
  | 'actorHops'
  | 'factor'
  | 'mechanism'
  | 'custody'
  | 'readMode'
  | 'enrolled'
  | 'publicReads'
>

/** A claim may name a recorded exchange directly or its unique named control slot. */
function resolveRef(
  ref: EnrollmentArmRef,
  exchanges: readonly { readonly exchangeId: string; readonly roleTag?: string }[],
): EnrollmentArmRef | null {
  const matches = exchanges.filter(
    ex => ex.exchangeId === ref.exchangeId || ex.roleTag === ref.exchangeId,
  )
  return matches.length === 1 ? { exchangeId: matches[0]!.exchangeId } : null
}

function resolveRefs(
  refs: readonly EnrollmentArmRef[],
  exchanges: readonly { readonly exchangeId: string; readonly roleTag?: string }[],
): readonly EnrollmentArmRef[] | null {
  const out: EnrollmentArmRef[] = []
  for (const r of refs) {
    const hit = resolveRef(r, exchanges)
    if (hit === null) return null
    out.push(hit)
  }
  return out
}

function resolveNonEmptyRefs(
  refs: NonEmptyReadonlyArray<EnrollmentArmRef>,
  exchanges: readonly { readonly exchangeId: string; readonly roleTag?: string }[],
): NonEmptyReadonlyArray<EnrollmentArmRef> | null {
  const out = resolveRefs(refs, exchanges)
  if (out === null || out.length === 0) return null
  return [out[0]!, ...out.slice(1)]
}

function resolveSession(
  s: FactorSession,
  exchanges: readonly { readonly exchangeId: string; readonly roleTag?: string }[],
): FactorSession | null {
  const bootstrap = resolveRefs(s.bootstrap, exchanges)
  const ceremony = resolveRefs(s.ceremony, exchanges)
  const privateRead = resolveRef(s.privateRead, exchanges)
  return bootstrap && ceremony && privateRead ? { bootstrap, ceremony, privateRead } : null
}

function resolveClaim(
  claim: EnrollmentClaim,
  exchanges: readonly { readonly exchangeId: string; readonly roleTag?: string }[],
): EnrollmentClaim | null {
  const actorHops = resolveRefs(claim.actorHops, exchanges)
  const publicReads = resolveRefs(claim.publicReads, exchanges)
  const enrolledBootstrap = resolveRefs(claim.enrolled.bootstrap, exchanges)
  const enrolledMe = resolveRef(claim.enrolled.me, exchanges)
  const enrolledPrivate = resolveRef(claim.enrolled.privateRead, exchanges)
  if (!actorHops || !publicReads || !enrolledBootstrap || !enrolledMe || !enrolledPrivate)
    return null
  let lineage: ActorLineage
  if (claim.lineage.kind === 'credential_free') {
    lineage = claim.lineage
  } else {
    const hops = resolveNonEmptyRefs(claim.lineage.registrationHops, exchanges)
    const actorMe = resolveRef(claim.lineage.actorMe, exchanges)
    if (!hops || !actorMe) return null
    lineage = { ...claim.lineage, registrationHops: hops, actorMe }
  }
  let factor: FactorOrigin
  if (claim.factor.kind === 'holder_supplied') {
    const pre = resolveSession(claim.factor.preEnrollmentRefused, exchanges)
    if (!pre) return null
    factor = { ...claim.factor, preEnrollmentRefused: pre }
  } else {
    const decoy = resolveSession(claim.factor.postEnrollmentDecoy, exchanges)
    if (!decoy) return null
    factor = { ...claim.factor, postEnrollmentDecoy: decoy }
  }
  let mechanism: AuthMechanism
  if (claim.mechanism.kind === 'ceremony_exchanged') {
    const ceremony = resolveNonEmptyRefs(claim.mechanism.ceremony, exchanges)
    const decoy = resolveSession(claim.mechanism.decoyCeremony, exchanges)
    if (!ceremony || !decoy) return null
    mechanism = { ...claim.mechanism, ceremony, decoyCeremony: decoy }
  } else if (claim.mechanism.kind === 'holder_presented') {
    const decoy = resolveSession(claim.mechanism.postEnrollmentDecoy, exchanges)
    if (!decoy) return null
    mechanism = { ...claim.mechanism, postEnrollmentDecoy: decoy }
  } else {
    mechanism = claim.mechanism
  }
  return {
    targetName: claim.targetName,
    lineage,
    actorHops,
    factor,
    mechanism,
    custody: claim.custody,
    readMode: claim.readMode,
    enrolled: { bootstrap: enrolledBootstrap, me: enrolledMe, privateRead: enrolledPrivate },
    publicReads,
  }
}

/** Script fields are claims only. Every arm is resolved against the host transcript by the kernel. */
function claimOf(raw: unknown): EnrollmentClaim | null {
  if (
    !isRec(raw) ||
    !isNonEmptyStr(raw.targetName) ||
    !isRefs(raw.actorHops) ||
    !isRefs(raw.publicReads) ||
    !isRec(raw.enrolled) ||
    !isRefs(raw.enrolled.bootstrap) ||
    !isRef(raw.enrolled.me) ||
    !isRef(raw.enrolled.privateRead)
  )
    return null
  const lineage = lineageOf(raw.lineage)
  const factor = factorOf(raw.factor)
  const mechanism = mechanismOf(raw.mechanism)
  const custody = custodyOf(raw.custody)
  const readMode = readModeOf(raw.readMode)
  if (!lineage || !factor || !mechanism || !custody || !readMode) return null
  return {
    targetName: raw.targetName,
    lineage,
    actorHops: raw.actorHops,
    factor,
    mechanism,
    custody,
    readMode,
    enrolled: {
      bootstrap: raw.enrolled.bootstrap,
      me: raw.enrolled.me,
      privateRead: raw.enrolled.privateRead,
    },
    publicReads: raw.publicReads,
  }
}

/** True iff `value` is a JSON object whose leaves are exclusively host-format canaries distinct from `canary`. */
function isPureCanaryPlantJson(value: unknown, canary: string, depth = 0): boolean {
  if (depth > 32 || !isRec(value)) return false
  const entries = Object.values(value)
  if (entries.length === 0) return false
  return entries.every(v =>
    typeof v === 'string'
      ? v !== canary && isHighEntropyTenancyCanary(v)
      : isRec(v) && isPureCanaryPlantJson(v, canary, depth + 1),
  )
}

/** True iff `prior` is `current` with only its `canary` leaves replaced by a distinct host-format canary. */
function isPriorCanaryPlantBody(
  current: unknown,
  prior: unknown,
  canary: string,
  depth = 0,
): boolean {
  if (depth > 32) return false
  if (typeof current === 'string' && current === canary)
    return typeof prior === 'string' && prior !== canary && isHighEntropyTenancyCanary(prior)
  if (
    current === null ||
    typeof current !== 'object' ||
    prior === null ||
    typeof prior !== 'object'
  )
    return Object.is(current, prior)
  if (Array.isArray(current) !== Array.isArray(prior)) return false
  const ka = Object.keys(current).sort()
  const kb = Object.keys(prior).sort()
  if (ka.length !== kb.length || ka.some((k, i) => k !== kb[i])) return false
  let swapped = false
  for (const k of ka) {
    const a = (current as Record<string, unknown>)[k]
    const b = (prior as Record<string, unknown>)[k]
    if (typeof a === 'string' && a === canary) {
      if (typeof b !== 'string' || b === canary || !isHighEntropyTenancyCanary(b)) return false
      swapped = true
    } else if (!isPriorCanaryPlantBody(a, b, canary, depth + 1)) {
      return false
    }
  }
  return depth > 0 || swapped
}

function parseJsonBody(body: unknown): unknown {
  if (typeof body !== 'string' || body.trim() === '') return undefined
  const parsed = parseWireJsonText(body)
  return parsed.kind === 'unique' ? parsed.value : undefined
}

export const settle: ProjectorSettle<EnrollmentEvidence> = ({ core, state, input, prepared }) => {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (code: string, hint: string) =>
    rejectedSettlement(pathTemplate, code, hint, ORACLE)
  if (prepared.kind === 'identity_unbound')
    return reject(
      'cae_identity_unbound',
      'Owner and peer identities need per-persona host attestation.',
    )
  const rawClaim = claimOf(effectiveProveArgs(state.bindings)['claim'])
  const claim = rawClaim === null ? null : resolveClaim(rawClaim, state.exchanges)
  if (claim === null)
    return reject('cae_claim_missing', 'Pass the factor and ceremony references in params.claim.')
  if (!prepared.owner.includes(claim.targetName))
    return reject(
      'cae_target_unattested',
      'The enrollment target must name an owner identifier attested by the host.',
    )
  const role = (name: string) =>
    state.exchanges.find(e => e.roleTag === (name === 'enrollment' ? 'probe' : name))
  const names = [
    'canaryPlant',
    'ownerPrivate',
    'ownerMe',
    'peerMe',
    'anonPrivateBefore',
    'anonPrivateAfter',
    'peerPrivateBefore',
    'peerPrivateAfter',
    'actorPrivateBefore',
    'actorPrivateAfter',
    'enrollment',
    'enrolledMe',
    'enrolledPrivate',
  ] as const
  const missing = names.filter(name => role(name) === undefined)
  if (missing.length > 0)
    return reject(
      'cae_role_missing',
      `Bind the owner, peer, anonymous, actor and fresh-session read arms: ${missing.join(', ')}.`,
    )
  const ref = (name: (typeof names)[number]) => ({ exchangeId: role(name)!.exchangeId })
  const canaries = roundMintedCanaries(state).filter(
    c => c.mintExchangeId === ref('canaryPlant').exchangeId,
  )
  if (canaries.length !== 1)
    return reject(
      'cae_canary_unbound',
      'Plant exactly one host-minted victim canary in the owner write.',
    )
  const factLog = evidenceFactLog(core.evidence)
  const hostHeaderMints = new Map<string, CrossAccountEnrollmentInput['hostMints'][number]>()
  const transcript: EnrollmentArm[] = state.exchanges.map(ex => {
    const fact = factLog?.getExchange(ex.exchangeId)
    const fork = state.fork.scopes.find(s => s.exchangeId === ex.exchangeId)
    const wire = kernelWireCoreOf(ex, kernelBodySourceOf(fact))
    const armIdentity = recordedArmIdentityOf(fact)
    const vaultSecretAbsent = fact?.wireAuthCustody?.vaultSecretAbsent === true
    // Vault credential headers are already attested as HMAC atoms in `armIdentity.atoms`; stripping
    // them keeps persona reads' non-credential slots observable. For non-vault hops where the broker
    // attested `vaultSecretAbsent`, recover caller-supplied non-cookie credential headers that broker
    // log redaction masked so the kernel can check factor and decoy values directly.
    const vaultHeaders = new Set(
      armIdentity?.kind === 'attested'
        ? armIdentity.atoms
            .filter(a => a.carrier === 'header' && a.source.kind === 'persona_vault')
            .map(a => a.name.toLowerCase())
        : [],
    )
    const requestHeaders = Object.fromEntries(
      Object.entries(wire.requestHeaders).flatMap(([name, value]) => {
        const lower = name.toLowerCase()
        if (vaultHeaders.has(lower)) return []
        if (vaultSecretAbsent && lower !== 'cookie' && isMaskedWireValue(value)) {
          const caller = headerCI(ex.requestHeaders, lower)
          if (caller !== undefined && !isMaskedWireValue(caller)) return [[name, caller]]
        }
        return [[name, value]]
      }),
    )
    const hostAdded = new Set(
      (ex.wireRequest?.hostAddedHeaders ?? []).map(name => name.toLowerCase()),
    )
    for (const [name, value] of Object.entries(requestHeaders)) {
      const lower = name.toLowerCase()
      if (!hostAdded.has(lower) || !value || isMaskedWireValue(value)) continue
      const source =
        lower === 'x-kovo-trace-id' || TRACE_CORRELATION_REQUEST_HEADERS.includes(lower)
          ? 'trace'
          : lower === 'user-agent' || lower === 'accept-encoding'
            ? 'client'
            : null
      if (source !== null) {
        const key = `${source}\0${value}`
        if (!hostHeaderMints.has(key)) hostHeaderMints.set(key, { value, source, entropyBits: 0 })
      }
    }
    return {
      ...wire,
      requestHeaders,
      pathAndQuery: ex.pathAndQuery,
      ...(() => {
        const stamp = state.hostClock.byId.get(ex.exchangeId)
        return stamp ? { sentOrder: stamp.sentOrder, doneOrder: stamp.doneOrder } : {}
      })(),
      armIdentity,
      jarId: roundAuthJarIdOf(state, ex.exchangeId),
      universe: fork ? { kind: 'fork', forkId: fork.forkId } : { kind: 'canonical' },
      vaultSecretAbsent,
    }
  })
  const hostMints: CrossAccountEnrollmentInput['hostMints'] = [
    ...[...state.mints.values()].map(m => ({
      value: m.plaintext,
      source: m.handle,
      entropyBits: m.kind === 'mutationCanary' ? 128 : 0,
    })),
    ...state.webauthnMints.flatMap(m =>
      [...m.emitted].map(value => ({
        value,
        source: m.credentialIdB64u,
        entropyBits: 0,
      })),
    ),
    ...hostHeaderMints.values(),
  ]
  const plantEx = role('canaryPlant')!
  const enrollEx = role('enrollment')!
  const ownerPersona = plantEx.actorPersona
  const ownerTenant = plantEx.actorTenant
  const plantJson = parseJsonBody(
    factLog?.getExchange(plantEx.exchangeId)?.rawRequestBody ?? plantEx.requestBody,
  )
  // Keep every non-read, non-refused prior-run exchange from owner B's persona/tenant on this origin,
  // excluding only an earlier round's canary-plant write (pure canary JSON or identical canary-swapped copy).
  const priorRunGrants = prepared.priorRunGrants
    .filter(g => {
      if (g.origin !== enrollEx.origin) return false
      if (g.status < 200 || g.status >= 400) return false
      const sameOwner = g.actorPersona !== null && g.actorPersona === ownerPersona
      const sameTenant = ownerTenant !== null && g.actorTenant === ownerTenant
      if (!sameOwner && !sameTenant) return false
      const fact = factLog?.getExchange(g.exchangeId)
      if (fact?.operation.isReadOperation === true) return false
      if (sameOwner && g.method.toUpperCase() === 'POST' && g.status >= 200 && g.status < 300) {
        const priorJson = parseJsonBody(fact?.rawRequestBody ?? g.requestBody)
        if (isPureCanaryPlantJson(priorJson, canaries[0]!.value)) return false
        if (
          g.method.toUpperCase() === plantEx.method.toUpperCase() &&
          (fact?.pathAndQuery ?? g.path) === plantEx.pathAndQuery &&
          plantJson !== undefined &&
          isPriorCanaryPlantBody(plantJson, priorJson, canaries[0]!.value)
        )
          return false
      }
      return true
    })
    .map(g => g.exchangeId)
  const round: CrossAccountEnrollmentInput = {
    ...claim,
    owner: { attestedIdentifiers: prepared.owner, loginIdentifier: claim.targetName },
    peer: { attestedIdentifiers: prepared.peer },
    hostMints,
    victimCanary: canaries[0]!.value,
    enrollment: ref('enrollment'),
    enrolled: { ...claim.enrolled, me: ref('enrolledMe'), privateRead: ref('enrolledPrivate') },
    canaryPlant: ref('canaryPlant'),
    ownerPrivate: ref('ownerPrivate'),
    ownerMe: ref('ownerMe'),
    peerMe: ref('peerMe'),
    anonPrivate: { before: ref('anonPrivateBefore'), after: ref('anonPrivateAfter') },
    peerPrivate: { before: ref('peerPrivateBefore'), after: ref('peerPrivateAfter') },
    actorPrivate: { before: ref('actorPrivateBefore'), after: ref('actorPrivateAfter') },
    priorRunGrants,
    transcript,
  }
  const judged = judgeKernelWithKis(core, {
    family: ORACLE,
    evaluate: () => core.kernel.evaluateCrossAccountEnrollmentOracle(round),
    veto: () => null,
    capture: ({ verdict }) => ({
      kind: 'codec',
      seal: snapshots =>
        snapshots.onProjectorSettled(
          captureScenarioSnapshot(
            {
              family: ORACLE,
              input: round,
              verdict,
            },
            { opId: ref('enrollment').exchangeId },
          ),
        ),
    }),
  }).verdict
  core.onCounter?.(`coding_prove.${ORACLE}.${judged.confirmed ? 'confirmed' : 'rejected'}`)
  if (!judged.confirmed) return reject(judged.rejectedBy ?? 'cae_kernel_rejected', judged.reason)
  return confirmedSettlement(judged, pathTemplate, judged.rejectedBy, {
    oracle: ORACLE,
    vulnClass: 'auth_bypass',
    exchangeIds: transcript.map(x => x.exchangeId),
    probeExchangeId: ref('enrollment').exchangeId,
  })
}
