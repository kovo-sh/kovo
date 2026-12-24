/**
 * Test fixture builder: the retired multi-kind agent-script receipt shaper (BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT) plus
 * the race conservation receipt builder (`buildRaceConservationReceipt`, moved here from the kernel by DJ-BL6-S3);
 * this keeps the `verifyReceipt` rule suites fed with the same fixture receipt shapes. Every receipt built
 * here is still re-checked by the live kernel (`verifyReceipt` / the production envelopes).
 */
import {
  HostFactLog,
  type HostExchangeFact,
  type HostExchangeFactInput,
  type HostFactLogOptions,
} from '../../src/server/host-fact-log.ts'
import {
  DEFAULT_ORACLE_SPEC_REGISTRY,
  isOobLabel,
  isSignedUrlMintLabel,
} from '../../src/server/oracle-spec.ts'
import { isMissingAuthenticationLabel } from '../../src/server/kernel/causal/anon-create-entitlement.ts'
import { isHttp2xx as is2xxStatus } from '../../src/server/kernel/fact-graph/predicates.ts'
import { stepMutatesState, type ImpactStep } from '../../src/server/oracle-invariants.ts'
import {
  defaultHostMintedOracle,
  derivedTimingVulnClassForFamily,
  diffRequestParams,
  exactPathnameOf,
  isCrossSiteSendableCsrfRequest,
  timingArmIdentityOf,
  type HostMintedExpressionChallenge,
  type ProofReceipt,
  type ReceiptOobEvent,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
  type ScriptProofExchange,
} from '../../src/server/proof-receipt.ts'
import { buildProofReceipt } from './proof-receipt-fixture.ts'

/** Fixture OOB receipt: one durable host OOB event plus its carrying exchanges (moved out of the kernel by B2D W2.1). */
export function buildOobReceipt(input: {
  vulnClass: string
  origin: string
  method?: string
  pathAndQuery?: string
  param?: string
  exchangeIds: readonly string[]
  oobEventId: string
  claimedDelta: string
  injectedAtMs?: number
}): ProofReceipt {
  return buildProofReceipt({
    vulnClass: input.vulnClass,
    target: {
      origin: input.origin,
      ...(input.method ? { method: input.method.toUpperCase() } : {}),
      ...(input.pathAndQuery ? { pathAndQuery: input.pathAndQuery } : {}),
      ...(input.param ? { param: input.param } : {}),
    },
    exchangeIds: [...new Set(input.exchangeIds)],
    oobEventIds: [input.oobEventId],
    browserTraceIds: [],
    claimedDelta: input.claimedDelta,
    ...(input.injectedAtMs !== undefined ? { injectedAtMs: input.injectedAtMs } : {}),
  })
}

const singleHopSpec = (vulnClass: string) =>
  DEFAULT_ORACLE_SPEC_REGISTRY.resolveByExactLabel(vulnClass, { scope: 'single_hop' })

const claimString = (claim: Readonly<Record<string, unknown>>, key: string): string =>
  typeof claim[key] === 'string' ? (claim[key] as string).trim() : ''

/**
 * Race conservation receipt fixture from a typed `race` claim (BL-RACE-ONLY-AGENT-SCRIPT-RECEIPT; moved out of the
 * kernel by DJ-BL6-S3: no production caller). The claim only names exchange IDs; bodies, ordering, and roles come
 * from the immutable host `HostFactLog`. Null when a role is missing, aliased, or absent from the log (fail closed).
 * `verifyReceipt()` re-checks the result.
 */
export function buildRaceConservationReceipt(
  claim: {
    readonly exchangeIds: readonly string[]
    readonly burstExchangeIds?: readonly string[]
    readonly baselineExchangeId?: string
    readonly postExchangeId?: string
    readonly serialExchangeIds?: readonly string[]
    readonly serialPreExchangeId?: string
    readonly serialPostExchangeId?: string
    readonly vulnClass?: string
    readonly balanceField?: string
    readonly capField?: string
  },
  factLog: HostFactLog,
  origin: string,
  title: string,
): { receipt: ProofReceipt; transcript: ReceiptTranscript } | null {
  const fields: Readonly<Record<string, unknown>> = claim
  const hostId = (key: string): string | null => {
    const id = fields[key]
    return typeof id === 'string' && factLog.getExchange(id) ? id : null
  }
  const hostIds = (value: unknown): string[] => [
    ...new Set(
      (Array.isArray(value) ? value : []).filter(
        (id): id is string => typeof id === 'string' && id.length > 0 && !!factLog.getExchange(id),
      ),
    ),
  ]
  const sortByHostOrder = (ids: readonly string[]): string[] =>
    factLog.orderedExchanges(ids).map(fact => fact.exchangeId)
  const baselineId = hostId('baselineExchangeId')
  const postId = hostId('postExchangeId')
  const burstIds = hostIds(claim.burstExchangeIds ?? claim.exchangeIds)
  const serialIds = hostIds(claim.serialExchangeIds)
  const serialPreId = hostId('serialPreExchangeId')
  const serialPostId = hostId('serialPostExchangeId')
  if (!baselineId || !postId || burstIds.length < 2 || serialIds.length === 0) return null
  // C-5: Every role must refer to a disjoint host exchange ID (no role aliasing).
  const roleIdList = [
    baselineId,
    ...burstIds,
    postId,
    ...(serialPreId ? [serialPreId] : []),
    ...serialIds,
    ...(serialPostId ? [serialPostId] : []),
  ]
  if (new Set(roleIdList).size !== roleIdList.length) return null
  const sortedBurstIds = sortByHostOrder(burstIds)
  const sortedSerialIds = sortByHostOrder(serialIds)
  const firstBurst = factLog.getExchange(sortedBurstIds[0]!)
  if (!firstBurst) return null
  const armOverrides = new Map<string, ImpactStep['arm']>()
  const evidenceRoleOverrides = new Map<string, string>()
  const assign = (id: string, arm: ImpactStep['arm'], role: string) => {
    armOverrides.set(id, arm)
    evidenceRoleOverrides.set(id, role)
  }
  assign(baselineId, 'setup', 'baseline_read')
  sortedBurstIds.forEach((id, index) => assign(id, 'probe', `burst_${index + 1}`))
  assign(postId, 'control', 'post_read')
  if (serialPreId) assign(serialPreId, 'control', 'serial_pre_read')
  sortedSerialIds.forEach((id, index) => assign(id, 'control', `serial_control_${index + 1}`))
  if (serialPostId) assign(serialPostId, 'control', 'serial_post_read')
  const rawClass = claimString(fields, 'vulnClass')
  const balanceField = claimString(fields, 'balanceField')
  const capField = claimString(fields, 'capField')
  return {
    receipt: buildProofReceipt({
      vulnClass:
        singleHopSpec(rawClass)?.id === 'conserved_balance' ? rawClass : 'race_double_spend',
      target: {
        origin: firstBurst.origin || origin,
        method: firstBurst.method.toUpperCase(),
        pathAndQuery: firstBurst.pathAndQuery,
      },
      // C-5: sort exchangeIds by host transcript order; never trust worker
      // array order, claim `requestBody`, or uncorroborated `unitDebit`.
      exchangeIds: sortByHostOrder(roleIdList),
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta:
        `${title} — conserved-balance race over ${sortedBurstIds.length} burst + ${sortedSerialIds.length} serial control exchange(s).`.slice(
          0,
          1200,
        ),
      ...(balanceField || capField
        ? {
            conservedBalance: {
              ...(balanceField ? { balanceField } : {}),
              ...(capField ? { capField } : {}),
            },
          }
        : {}),
    }),
    transcript: factLog.toReceiptTranscript({ armOverrides, evidenceRoleOverrides }),
  }
}

/** Fixture-side label resolver: the `auth_bypass` single-hop spec owns this label. */
export const isAuthBypassLabel = (vulnClass: string): boolean =>
  singleHopSpec(vulnClass)?.id === 'auth_bypass'

function resolveImpactClassForLabel(vulnClass: string) {
  const spec = singleHopSpec(vulnClass)
  return spec?.singleHopRule === 'impact' ? spec.impactClass : undefined
}

function canonicalVulnClassForImpact(impactClass: string): string | undefined {
  return DEFAULT_ORACLE_SPEC_REGISTRY.list().some(spec => spec.impactClass === impactClass)
    ? impactClass
    : undefined
}

const NOSQL_RE = /^(?:nosqli|nosql_injection)$/i
const ANON_HANDLE_RE = /^(?:anon|anonymous|guest|unauthenticated)$/i

function normalizedAuthHandle(handle: string | null | undefined): string | null {
  if (!handle) return null
  const trimmed = handle.trim().toLowerCase()
  if (!trimmed || ANON_HANDLE_RE.test(trimmed)) return null
  return trimmed
}

function headerValue(
  headers: Record<string, string> | null | undefined,
  name: string,
): string | null {
  if (!headers) return null
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase() && typeof value === 'string' && value.length > 0)
      return value
  }
  return null
}

function derivedExpressionVulnClassForFamily(
  family: HostMintedExpressionChallenge['family'],
): string {
  if (family === 'ssti') return 'ssti'
  if (family === 'cmdi') return 'command_injection'
  if (family === 'sqli') return 'sqli_error'
  return 'injection'
}

function deriveDifferingParam(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): string | null {
  try {
    const controlUrl = new URL(control.step.pathAndQuery ?? '', 'http://kovo.invalid')
    const probeUrl = new URL(probe.step.pathAndQuery ?? '', 'http://kovo.invalid')
    for (const [key, value] of probeUrl.searchParams.entries()) {
      if (controlUrl.searchParams.get(key) !== value) return key
    }
  } catch {
    /* not a URL-shaped request */
  }
  const diff = diffRequestParams(control, probe)
  return diff.differingKeys.length === 1 ? diff.differingKeys[0]! : null
}

const SCRIPT_EXCHANGE_KEYS = [
  'credentialPlacement',
  'wireCredentialProvenance',
  'raceBatchId',
  'hostExpressionChallenge',
  'hostTimingChallenge',
  'hostBooleanPair',
  'hostRedirectCanaryHost',
  'startedAt',
  'endedAt',
  'consumedCapabilityId',
  'sessionRole',
  'consumedCapabilities',
  'artifact',
] as const

/** Fixture `HostFactLog` over `ScriptProofExchange` items (production logs come from the transcript store). */
export function factLogFromScriptExchanges(
  exchanges: readonly ScriptProofExchange[],
  oobEvents?: readonly ReceiptOobEvent[],
  options?: HostFactLogOptions,
): HostFactLog {
  const log = new HostFactLog(options)
  exchanges.forEach((ex, index) => {
    const picked: Record<string, unknown> = {}
    for (const key of SCRIPT_EXCHANGE_KEYS) if (ex[key] !== undefined) picked[key] = ex[key]
    const fields: Record<string, unknown> = {
      ...picked,
      seq: typeof ex.seq === 'number' && Number.isFinite(ex.seq) ? ex.seq : index + 1,
      exchangeId: ex.exchangeId,
      op: ex.op || undefined,
      method: ex.method,
      origin: ex.origin,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      requestHeaders: ex.requestHeaders ?? null,
      rawRequestBody: ex.requestBody ?? null,
      responseHeaders: ex.responseHeaders ?? null,
      rawResponseBody: ex.body ?? null,
      actor: ex.personaHandle ?? null,
      actorRoleLabel: ex.actorRoleLabel ?? null,
      ambientAuth: ex.ambientAuth,
      sameSite: ex.sessionSameSite,
      durationMs: ex.durationMs ?? 0,
      sessionId:
        ex.sessionId !== undefined
          ? ex.sessionId
          : ex.wireCredentialProvenance?.session || undefined,
    }
    log.recordExchange(
      Object.fromEntries(
        Object.entries(fields).filter(([, v]) => v !== undefined),
      ) as unknown as HostExchangeFactInput,
    )
  })
  for (const oob of oobEvents ?? []) log.recordOobEvent(oob)
  return log
}

function recordField(record: Record<string, unknown>, key: string): unknown {
  return record[key]
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.length > 0)
    : []
}

/**
 * Derive a receipt from a confirmed script run. `claims` only select class,
 * target, and exchange IDs; bodies, actor roles/tenants, ambient auth, SameSite,
 * and ordering come from the immutable `HostFactLog`.
 */
/** C-7: host-authoritative boolean arms: every host exchange stamped with a cited pair challenge (no cherry-picked rounds). */
function hostBooleanPairArms(
  factLog: HostFactLog,
  wControls: readonly string[],
  wVariants: readonly string[],
): BooleanPairArms | null {
  const stamp = (id: string) => factLog.getExchange(id)?.hostBooleanPair
  const sized = (a: BooleanPairArms) =>
    a.controls.length >= 2 && a.controls.length === a.variants.length ? a : null
  if (![...wControls, ...wVariants].some(id => stamp(id)))
    return sized({ controls: [...wControls], variants: [...wVariants], baselines: [] })
  const truth = new Map<string, string>() // challengeId -> truth of the control side; any unstamped/inconsistent cited arm fails closed
  for (const [ids, flip] of [
    [wControls, false],
    [wVariants, true],
  ] as const)
    for (const id of ids) {
      const s = stamp(id),
        t = s?.arm === 'baseline' ? null : flip ? (s?.arm === 'true' ? 'false' : 'true') : s?.arm
      if (!s || !t || (truth.get(s.challengeId) ?? t) !== t) return null
      truth.set(s.challengeId, t)
    }
  const rounds = factLog
    .orderedExchanges()
    .filter(ex => ex.hostBooleanPair && truth.has(ex.hostBooleanPair.challengeId))
  const pick = (keep: (arm: string, t: string) => boolean) =>
    rounds
      .filter(ex => keep(ex.hostBooleanPair!.arm, truth.get(ex.hostBooleanPair!.challengeId)!))
      .map(ex => ex.exchangeId)
  return sized({
    controls: pick((a, t) => a === t),
    variants: pick((a, t) => a !== t && a !== 'baseline'),
    baselines: pick(a => a === 'baseline'),
  })
}
type BooleanPairArms = { controls: string[]; variants: string[]; baselines: string[] }

export function buildAgentScriptReceipt(input: {
  claims: readonly Record<string, unknown>[]
  exchanges: readonly ScriptProofExchange[]
  /** Optional pre-populated immutable HostFactLog (takes precedence over `exchanges`). */
  factLog?: HostFactLog
  /** Host-recorded OOB callback events (for `kind === 'oob'` claims). */
  oobEvents?: readonly ReceiptOobEvent[]
  origin: string
  title: string
  runId?: string
}): {
  receipt: ProofReceipt
  transcript: ReceiptTranscript
  factLog: HostFactLog
  armOverrides: Map<string, ImpactStep['arm']>
  evidenceRoleOverrides?: Map<string, string>
} | null {
  const factLog =
    input.factLog ??
    factLogFromScriptExchanges(
      input.exchanges,
      input.oobEvents,
      input.runId ? { runId: input.runId } : undefined,
    )
  const hasExchange = (id: string): boolean => Boolean(factLog.getExchange(id))
  const sortByHostOrder = (ids: readonly string[]): string[] =>
    factLog.orderedExchanges(ids).map(fact => fact.exchangeId)
  const buildTranscript = (
    armOverrides: ReadonlyMap<string, ImpactStep['arm']>,
    extra?: {
      evidenceRoleOverrides?: ReadonlyMap<string, string>
    },
  ): ReceiptTranscript =>
    factLog.toReceiptTranscript({
      armOverrides,
      ...(extra?.evidenceRoleOverrides
        ? { evidenceRoleOverrides: extra.evidenceRoleOverrides }
        : {}),
    })
  const cited = (ids: readonly string[]) => ids.filter(hasExchange)

  // P0 #2: First-class `signed_url_mint` host-verified differential receipt branch.
  for (const claim of input.claims) {
    const kind = recordField(claim, 'kind')
    const rawTermClass =
      typeof recordField(claim, 'terminalVulnClass') === 'string'
        ? (recordField(claim, 'terminalVulnClass') as string).trim()
        : typeof recordField(claim, 'vulnClass') === 'string'
          ? (recordField(claim, 'vulnClass') as string).trim()
          : ''
    if (!isSignedUrlMintLabel(rawTermClass)) continue
    if (kind !== 'composite_receipt' && kind !== 'signed_url_mint' && kind !== 'impact') continue
    const explicitControl =
      typeof recordField(claim, 'controlExchangeId') === 'string'
        ? (recordField(claim, 'controlExchangeId') as string)
        : cited(stringArray(recordField(claim, 'controlExchangeIds')))[0]
    const explicitProbe =
      typeof recordField(claim, 'probeExchangeId') === 'string'
        ? (recordField(claim, 'probeExchangeId') as string)
        : typeof recordField(claim, 'terminalExchangeId') === 'string'
          ? (recordField(claim, 'terminalExchangeId') as string)
          : undefined
    const claimIds = cited(stringArray(recordField(claim, 'exchangeIds')))
    const probeId =
      (explicitProbe && hasExchange(explicitProbe)
        ? explicitProbe
        : claimIds[claimIds.length - 1]) ?? null
    const controlId =
      (explicitControl && hasExchange(explicitControl)
        ? explicitControl
        : claimIds.find(id => id !== probeId)) ?? null
    if (!controlId || !probeId || controlId === probeId) continue
    const probe = factLog.getExchange(probeId)
    if (!probe) continue
    const exchangeIds = sortByHostOrder([controlId, probeId])
    const armOverrides = new Map<string, ImpactStep['arm']>([
      [controlId, 'control'],
      [probeId, 'probe'],
    ])
    const transcript = buildTranscript(armOverrides)
    return {
      receipt: buildProofReceipt({
        vulnClass: 'signed_url_mint',
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta:
          `${input.title} — host-verified cloud-storage signed-URL minting differential over control (${controlId}) and probe (${probeId}).`.slice(
            0,
            1200,
          ),
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'impact') continue
    const impactClass = recordField(claim, 'impactClass')
    if (typeof impactClass !== 'string') continue
    const rawVulnClass = recordField(claim, 'vulnClass')
    const explicitVuln = typeof rawVulnClass === 'string' ? rawVulnClass.trim().toLowerCase() : ''
    const vulnClass =
      explicitVuln && isAuthBypassLabel(explicitVuln)
        ? explicitVuln
        : impactClass === 'injection' && /^(?:sqli|sql_injection)$/i.test(explicitVuln)
          ? 'sqli_error'
          : explicitVuln && resolveImpactClassForLabel(explicitVuln) === impactClass
            ? explicitVuln
            : canonicalVulnClassForImpact(impactClass)
    if (!vulnClass) continue
    const probeId = recordField(claim, 'probeExchangeId')
    if (typeof probeId !== 'string') continue
    const probe = factLog.getExchange(probeId)
    if (!probe) continue
    const controlIds = cited(stringArray(recordField(claim, 'controlExchangeIds')))
    const rawBeforeId = recordField(claim, 'beforeExchangeId')
    const beforeId =
      typeof rawBeforeId === 'string' && hasExchange(rawBeforeId) ? rawBeforeId : null
    const rawAfterId = recordField(claim, 'afterExchangeId')
    const afterId = typeof rawAfterId === 'string' && hasExchange(rawAfterId) ? rawAfterId : null
    // Dedupe in host order so pre/post mutation readbacks
    // stay strictly around the mutating probe in `findPersistence()`.
    const exchangeIds = sortByHostOrder([
      ...(beforeId ? [beforeId] : []),
      ...controlIds,
      probeId,
      ...(afterId ? [afterId] : []),
    ])
    if (exchangeIds.length === 0) continue
    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const id of controlIds) armOverrides.set(id, 'control')
    if (beforeId) armOverrides.set(beforeId, 'control')
    if (afterId) armOverrides.set(afterId, 'control')
    armOverrides.set(probeId, 'probe')
    // H-13: never trust script `requestBody`, `ambient`, `sameSite`, or `oracleEvents`;
    // bodies, ambient auth, SameSite, and oracle events come
    // from HostFactLog exchanges and headers.
    const transcript = buildTranscript(armOverrides)
    const hostOracleEvents: string[] = []
    if (impactClass === 'csrf' && beforeId && afterId) {
      const probeEntry = transcript.entries?.find(e => e.exchangeId === probeId)
      const probeStep = probeEntry?.step
      if (probeStep && is2xxStatus(probeStep.status) && stepMutatesState(probeStep)) {
        // H-13: Only emit host-observed csrf_state_change when the request is genuinely
        // cross-site sendable (pure cookie placement, SameSite=None, simple Content-Type,
        // no custom auth/CSRF headers or tokens, foreign Origin/Referer).
        const sendable = isCrossSiteSendableCsrfRequest(
          probeStep,
          probe.origin || input.origin,
          probeEntry,
        )
        if (sendable.sendable) {
          hostOracleEvents.push('csrf_state_change')
        }
      }
    }
    const proofPatterns = stringArray(recordField(claim, 'proofPatterns'))
      .filter(p => p.length >= 4 && p.length <= 200)
      .slice(0, 4)
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta:
          `${input.title} — script claims ${impactClass} impact over ${exchangeIds.length} host-recorded exchange(s).`.slice(
            0,
            1200,
          ),
        ...(recordField(claim, 'expectControlDenied') === true
          ? { expectControlDenied: true }
          : {}),
        ...(hostOracleEvents.length ? { oracleEvents: hostOracleEvents } : {}),
        ...(proofPatterns.length ? { proofPatterns } : {}),
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'boundary') continue
    const rawBoundaryClass = recordField(claim, 'boundaryClass')
    if (typeof rawBoundaryClass !== 'string') continue
    const boundaryClass = rawBoundaryClass.toLowerCase()
    if (boundaryClass !== 'access' && boundaryClass !== 'auth') continue
    const controlId = recordField(claim, 'controlExchangeId')
    const probeId = recordField(claim, 'probeExchangeId')
    if (typeof controlId !== 'string' || typeof probeId !== 'string') continue
    const control = factLog.getExchange(controlId)
    const probe = factLog.getExchange(probeId)
    if (!control || !probe) continue
    const rawVuln =
      typeof recordField(claim, 'vulnClass') === 'string'
        ? (recordField(claim, 'vulnClass') as string).trim().toLowerCase()
        : ''
    // H-14: A probe carrying a persona, sealed capability, session jar, cookie, or host wire
    // credential provenance that the control lacked cannot auto-classify as an unauthenticated auth_bypass.
    const prbWire = probe.wireCredentialProvenance
    const ctlWire = control.wireCredentialProvenance
    const probeWireHasHostCred = Boolean(
      prbWire &&
      (prbWire.sources.some(
        s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed',
      ) ||
        prbWire.vaultHeaderNames.length > 0 ||
        prbWire.vaultCookieNames.length > 0 ||
        prbWire.jarCookieNames.length > 0 ||
        (prbWire.session && prbWire.session !== (control.sessionId ?? ctlWire?.session ?? null))),
    )
    const probeHasHostCredential = Boolean(
      normalizedAuthHandle(probe.actor) ||
      probe.consumedCapabilityId ||
      (probe.consumedCapabilities && probe.consumedCapabilities.length > 0) ||
      (probe.sessionId && probe.sessionId !== (control.sessionId ?? ctlWire?.session ?? null)) ||
      (headerValue(probe.requestHeaders, 'cookie') &&
        headerValue(probe.requestHeaders, 'cookie') !==
          headerValue(control.requestHeaders, 'cookie')) ||
      probeWireHasHostCred,
    )
    const missingAuth = boundaryClass === 'auth' && isMissingAuthenticationLabel(rawVuln),
      isAuthBypass =
        isAuthBypassLabel(rawVuln) ||
        (boundaryClass === 'auth' &&
          !rawVuln &&
          !normalizedAuthHandle(control.actor) &&
          !probeHasHostCredential)
    const probeMethod = probe.method.toUpperCase()
    // Mutating BOLA/BFLA boundary claims require persisted before/after readbacks (`impact` claim);
    // only non-mutating read boundaries map directly onto `bola`/`bfla`. Auth bypass / forged-token
    // proofs on protected endpoints may use GET/HEAD/POST when control is 401/403 and probe returns
    // structured protected data.
    if (missingAuth || isAuthBypass) {
      // CWE-306: assessMissingAuthenticationDifferential owns the method rule (explicit reject)
      if (!missingAuth && !['GET', 'HEAD', 'POST'].includes(probeMethod)) continue
    } else if (probeMethod !== 'GET' && probeMethod !== 'HEAD') {
      continue
    }
    const vulnClass =
      rawVuln && (missingAuth || isAuthBypassLabel(rawVuln) || resolveImpactClassForLabel(rawVuln))
        ? rawVuln
        : isAuthBypass
          ? 'auth_bypass'
          : boundaryClass === 'auth'
            ? 'bfla'
            : 'bola'
    const exchangeIds = sortByHostOrder([controlId, probeId])
    const armOverrides = new Map<string, ImpactStep['arm']>([
      [controlId, 'control'],
      [probeId, 'probe'],
    ])
    const transcript = buildTranscript(armOverrides)
    const expectControlDenied = recordField(claim, 'expectControlDenied') !== false
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta:
          `${input.title} — ${isAuthBypass ? 'authentication' : 'access'} boundary crossed (${control.status ?? 'n/a'} control vs ${probe.status ?? 'n/a'} probe).`.slice(
            0,
            1200,
          ),
        expectControlDenied,
      }),
      transcript,
      factLog,
      armOverrides,
    }
  }

  // R2-C-6: worker `body_contains` markers stay leads;
  // only `defaultHostMintedOracle` expression challenges build this receipt,
  // confirmed only over >=2 distinct challenges (BH2-01).
  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'host_evaluated_expression') continue
    const controlIds = cited(stringArray(recordField(claim, 'controlIds')))
    const probeIds = cited(stringArray(recordField(claim, 'probeIds')))
    const challengeIds = stringArray(recordField(claim, 'hostMintedChallengeIds'))
    if (controlIds.length === 0 || probeIds.length === 0 || challengeIds.length === 0) continue
    const verifiedChallenges = challengeIds
      .map(id => defaultHostMintedOracle.getExpressionChallenge(id, factLog.runId))
      .filter((ch): ch is HostMintedExpressionChallenge => Boolean(ch))
    if (verifiedChallenges.length === 0) continue
    const probe = factLog.getExchange(probeIds[0]!)
    if (!probe) continue
    const exchangeIds = sortByHostOrder([...controlIds, ...probeIds])
    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const id of controlIds) armOverrides.set(id, 'control')
    for (const id of probeIds) armOverrides.set(id, 'probe')
    const baseTranscript = buildTranscript(armOverrides)
    const vulnClass = derivedExpressionVulnClassForFamily(verifiedChallenges[0]!.family)
    return {
      receipt: buildProofReceipt({
        vulnClass,
        target: {
          origin: probe.origin || input.origin,
          method: probe.method.toUpperCase(),
          pathAndQuery: probe.pathAndQuery,
        },
        exchangeIds,
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta:
          `${input.title} — host-minted expression evaluation verified across ${verifiedChallenges.length} challenge(s).`.slice(
            0,
            1200,
          ),
      }),
      transcript: {
        ...baseTranscript,
        hostExpressionChallenges: verifiedChallenges,
      },
      factLog,
      armOverrides,
    }
  }

  for (const claim of input.claims) {
    const kind = recordField(claim, 'kind')
    if (kind === 'structural_diff') {
      // C-7: worker ids only NAME host pair challenges; the host supplies every recorded baseline/true/false round of each.
      const arms = hostBooleanPairArms(
        factLog,
        cited(stringArray(recordField(claim, 'controlIds'))),
        cited(stringArray(recordField(claim, 'variantIds'))),
      )
      if (!arms) continue
      const { controls, variants } = arms,
        armSet = new Set([...controls, ...variants])
      const explicitBases = cited(stringArray(recordField(claim, 'baselineIds'))).filter(
        id => !armSet.has(id),
      )
      const baselines = [...new Set([...arms.baselines, ...explicitBases])]
      const armOverrides = new Map<string, ImpactStep['arm']>(),
        evidenceRoleOverrides = new Map<string, string>()
      for (const id of baselines) {
        if (!factLog.getExchange(id)?.hostBooleanPair) {
          armOverrides.set(id, 'control')
          evidenceRoleOverrides.set(id, 'benign_baseline')
        }
      }
      for (const id of controls) armOverrides.set(id, 'control')
      for (const id of variants) armOverrides.set(id, 'probe')
      const transcript = buildTranscript(
        armOverrides,
        evidenceRoleOverrides.size > 0 ? { evidenceRoleOverrides } : undefined,
      )
      const controlEntry = transcript.entries!.find(entry => entry.exchangeId === controls[0])
      const probeEntry = transcript.entries!.find(entry => entry.exchangeId === variants[0])
      if (!controlEntry || !probeEntry) continue
      const param = deriveDifferingParam(controlEntry, probeEntry)
      if (!param) continue
      const variantExchange = factLog.getExchange(variants[0]!)
      return {
        receipt: buildProofReceipt({
          vulnClass: NOSQL_RE.test(String(recordField(claim, 'vulnClass') ?? '').trim())
            ? 'nosqli'
            : 'sqli', // BH2-08
          target: {
            origin: variantExchange?.origin || input.origin,
            ...(probeEntry.step.method ? { method: probeEntry.step.method.toUpperCase() } : {}),
            ...(probeEntry.step.pathAndQuery ? { pathAndQuery: probeEntry.step.pathAndQuery } : {}),
            param,
          },
          exchangeIds: sortByHostOrder([...baselines, ...controls, ...variants]),
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta:
            `${input.title} — paired boolean differential over ${controls.length} recorded round(s).`.slice(
              0,
              1200,
            ),
        }),
        transcript,
        factLog,
        armOverrides,
        ...(evidenceRoleOverrides.size > 0 ? { evidenceRoleOverrides } : {}),
      }
    }
    if (kind === 'timing') {
      const controls = [...new Set(cited(stringArray(recordField(claim, 'controlIds'))))]
      const variants = [...new Set(cited(stringArray(recordField(claim, 'variantIds'))))]
      if (controls.length < 5 || variants.length < 5) continue
      const controlSet = new Set(controls)
      if (variants.some(id => controlSet.has(id))) continue
      const probe = factLog.getExchange(variants[0]!)
      const baseline = factLog.getExchange(controls[0]!)
      if (!probe || !baseline) continue
      const armOverrides = new Map<string, ImpactStep['arm']>()
      for (const id of controls) armOverrides.set(id, 'control')
      for (const id of variants) armOverrides.set(id, 'probe')
      const baseTranscript = buildTranscript(armOverrides)
      const byId = new Map((baseTranscript.entries ?? []).map(entry => [entry.exchangeId, entry]))
      const controlEntry = byId.get(controls[0]!)
      const probeEntry = byId.get(variants[0]!)
      if (!controlEntry || !probeEntry) continue
      const paramDiff = diffRequestParams(controlEntry, probeEntry)
      if (paramDiff.differingKeys.length !== 1) continue
      const param = paramDiff.differingKeys[0]!
      // H-15: Require host-minted timing challenge and strict timingArmIdentity consistency.
      const challengeId =
        typeof recordField(claim, 'hostMintedTimingChallengeId') === 'string'
          ? (recordField(claim, 'hostMintedTimingChallengeId') as string).trim()
          : ''
      const exChallenge = probe.hostTimingChallenge ?? baseline.hostTimingChallenge
      if (challengeId && exChallenge && exChallenge.challengeId !== challengeId) continue
      const rawChallenge =
        exChallenge ??
        (challengeId
          ? defaultHostMintedOracle.getTimingChallenge(challengeId, factLog.runId)
          : undefined)
      const verifiedChallenge = factLog.runId
        ? defaultHostMintedOracle.verifyTimingChallenge(rawChallenge, {
            runId: factLog.runId,
            origin: probe.origin || input.origin,
            method: probe.method,
            route: exactPathnameOf(probe.pathAndQuery),
            param,
            ...(rawChallenge === probe.hostTimingChallenge
              ? { armRole: 'probe', exchangeId: probe.exchangeId }
              : rawChallenge === baseline.hostTimingChallenge
                ? { armRole: 'control', exchangeId: baseline.exchangeId }
                : {}),
          })
        : null
      if (!verifiedChallenge) continue
      const baseId = timingArmIdentityOf(controlEntry, param)
      const allConsistent = [...controls, ...variants].every(id => {
        const entry = byId.get(id)
        if (!entry) return false
        const cur = timingArmIdentityOf(entry, param)
        return (
          cur.method === baseId.method &&
          cur.origin === baseId.origin &&
          cur.path === baseId.path &&
          cur.queryShape === baseId.queryShape &&
          cur.bodyShape === baseId.bodyShape &&
          cur.persona === baseId.persona &&
          cur.capabilitySet === baseId.capabilitySet &&
          cur.status === baseId.status
        )
      })
      if (!allConsistent) continue
      const derivedClass = derivedTimingVulnClassForFamily(verifiedChallenge.family)
      const stampedEntries = (baseTranscript.entries ?? []).map(entry =>
        armOverrides.has(entry.exchangeId) &&
        entry.hostTimingChallenge?.challengeId !== verifiedChallenge.challengeId
          ? {
              ...entry,
              hostTimingChallenge: defaultHostMintedOracle.stampTimingChallengeArm(
                verifiedChallenge,
                armOverrides.get(entry.exchangeId) === 'probe' ? 'probe' : 'control',
                {
                  origin: entry.origin,
                  method: entry.step.method,
                  route: entry.step.route,
                  param,
                  exchangeId: entry.exchangeId,
                },
              ),
            }
          : entry,
      )
      return {
        receipt: buildProofReceipt({
          vulnClass: derivedClass,
          target: {
            origin: probe.origin || input.origin,
            method: probe.method.toUpperCase(),
            pathAndQuery: probe.pathAndQuery,
            param,
          },
          exchangeIds: sortByHostOrder([...controls, ...variants]),
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta:
            `${input.title} — host-minted ${verifiedChallenge.family} timing separation over ${controls.length}/${variants.length} interleaved arms.`.slice(
              0,
              1200,
            ),
        }),
        transcript: { ...baseTranscript, entries: stampedEntries },
        factLog,
        armOverrides,
      }
    }
    if (kind === 'conserved_balance' || kind === 'race') {
      // Legacy fixture aliases normalize onto the typed production race claim.
      const pick = (key: string, alias: string) =>
        recordField(claim, key) ?? recordField(claim, alias)
      const built = buildRaceConservationReceipt(
        {
          ...claim,
          exchangeIds: stringArray(recordField(claim, 'exchangeIds')),
          baselineExchangeId: pick('baselineExchangeId', 'beforeExchangeId') as string | undefined,
          postExchangeId: pick('postExchangeId', 'afterExchangeId') as string | undefined,
          serialExchangeIds: pick('serialExchangeIds', 'controlExchangeIds') as
            | string[]
            | undefined,
        },
        factLog,
        input.origin,
        input.title,
      )
      if (!built) continue
      const armOverrides = new Map<string, ImpactStep['arm']>()
      const evidenceRoleOverrides = new Map<string, string>()
      for (const entry of built.transcript.entries ?? []) {
        if (!built.receipt.exchangeIds.includes(entry.exchangeId)) continue
        if (entry.step.arm) armOverrides.set(entry.exchangeId, entry.step.arm)
        if (entry.step.evidenceRole)
          evidenceRoleOverrides.set(entry.exchangeId, entry.step.evidenceRole)
      }
      return { ...built, factLog, armOverrides, evidenceRoleOverrides }
    }
  }

  // H-20: `prove.oob` branch: a host-verified OOB callback becomes a
  // `ProofReceipt` via `buildOobReceipt` (host OOB events + mint/injection/wait IDs).
  const allFacts = factLog.orderedExchanges()
  for (const claim of input.claims) {
    if (recordField(claim, 'kind') !== 'oob') continue
    if (recordField(claim, 'expectHit') === false) continue
    const rawMintId = recordField(claim, 'exchangeId') ?? recordField(claim, 'mintExchangeId')
    const mintId = typeof rawMintId === 'string' && hasExchange(rawMintId) ? rawMintId : null
    const mintExchange = mintId ? factLog.getExchange(mintId) : undefined
    const rawWaitId = recordField(claim, 'waitExchangeId')
    const explicitWaitId =
      typeof rawWaitId === 'string' && hasExchange(rawWaitId) ? rawWaitId : null
    const rawInjectId =
      recordField(claim, 'injectionExchangeId') ?? recordField(claim, 'carrierExchangeId')
    const explicitInjectId =
      typeof rawInjectId === 'string' && hasExchange(rawInjectId) ? rawInjectId : null
    const rawOobEventId = recordField(claim, 'oobEventId') ?? recordField(claim, 'subscriptionId')
    const explicitOobEventId =
      typeof rawOobEventId === 'string' && rawOobEventId.trim() ? rawOobEventId.trim() : null

    const mintToken = mintExchange?.artifact?.token?.trim() || null
    const hostOobEvents = input.oobEvents?.length ? input.oobEvents : factLog.listOobEvents()
    let oobEvent: ReceiptOobEvent | null = null
    if (hostOobEvents.length > 0) {
      oobEvent =
        hostOobEvents.find(
          ev =>
            ev.delivered &&
            Boolean(ev.token) &&
            ((explicitOobEventId && ev.id === explicitOobEventId) ||
              (mintToken && ev.token?.toLowerCase() === mintToken.toLowerCase()) ||
              (!explicitOobEventId && !mintToken)),
        ) ?? null
    }
    let derivedWaitId: string | null = explicitWaitId
    if (!oobEvent) {
      const waitRecord =
        (explicitWaitId ? factLog.getExchange(explicitWaitId) : undefined) ??
        allFacts.find(
          ex =>
            ex.op === 'oob' &&
            ex.artifact?.hit === true &&
            Boolean(ex.artifact?.token) &&
            (!mintToken || ex.artifact!.token!.toLowerCase() === mintToken.toLowerCase()),
        )
      if (waitRecord?.artifact?.hit === true && waitRecord.artifact.token) {
        // R2-H-11: Require the host-recorded relay callback timestamp (`artifact.receivedAtMs`);
        // NEVER synthesize it from the WAIT exchange end time or `Date.now()`.
        if (
          typeof waitRecord.artifact.receivedAtMs !== 'number' ||
          !Number.isFinite(waitRecord.artifact.receivedAtMs) ||
          waitRecord.artifact.receivedAtMs <= 0
        ) {
          continue
        }
        derivedWaitId = waitRecord.exchangeId
        const subMatch = /^\/oob\/pending\/([^/?#]+)/.exec(waitRecord.pathAndQuery ?? '')
        const derivedId =
          explicitOobEventId ??
          waitRecord.artifact.subscriptionId ??
          subMatch?.[1] ??
          waitRecord.exchangeId
        oobEvent = {
          id: derivedId,
          ...(waitRecord.artifact.callbackId ? { callbackId: waitRecord.artifact.callbackId } : {}),
          ...(waitRecord.artifact.canaryId ? { canaryId: waitRecord.artifact.canaryId } : {}),
          token: waitRecord.artifact.token,
          targetOrigin: input.origin,
          delivered: true,
          stage: 'immediate',
          receivedAtMs: waitRecord.artifact.receivedAtMs,
          ...(waitRecord.artifact.hostSignature
            ? { hostSignature: waitRecord.artifact.hostSignature }
            : {}),
          ...(waitRecord.artifact.callbackSignature
            ? { callbackSignature: waitRecord.artifact.callbackSignature }
            : {}),
        }
      }
    }
    if (!oobEvent || !oobEvent.delivered || !oobEvent.token) continue

    const token = oobEvent.token
    // R2-H-11: Strictly request-side carrier match (NEVER match `rawResponseBody`!).
    const carriesToken = (ex: HostExchangeFact): boolean => {
      if (ex.op === 'oob') return false
      if ((ex.pathAndQuery ?? '').includes(token)) return true
      if ((ex.rawRequestBody ?? '').includes(token)) return true
      if (ex.requestHeaders === null) return true // an unrecorded plane may carry it (fail closed)
      if (Object.values(ex.requestHeaders).some(v => String(v).includes(token))) return true
      return false
    }
    const allCarriers = allFacts.filter(carriesToken)
    const explicitCarrier = explicitInjectId ? factLog.getExchange(explicitInjectId) : undefined
    // Never let worker-chosen `explicitInjectId` pick a non-carrying (echo-only) exchange!
    const carryingExchanges = explicitCarrier
      ? carriesToken(explicitCarrier)
        ? [explicitCarrier]
        : []
      : allCarriers
    const primaryCarrier = carryingExchanges.length === 1 ? carryingExchanges[0]! : null
    // Cite host-signed mint/wait only beside a signed carrier (an unsigned one fails the 1-node custody envelope).
    const signedCarrier = Boolean(primaryCarrier?.hostSignature)
    const citeOob = (id: string | null): boolean =>
      Boolean(id && (!signedCarrier || factLog.getExchange(id)?.hostSignature))
    const exchangeIds = sortByHostOrder([
      ...(citeOob(mintId) ? [mintId!] : []),
      ...carryingExchanges.map(ex => ex.exchangeId),
      ...(citeOob(derivedWaitId) ? [derivedWaitId!] : []),
    ])
    if (exchangeIds.length === 0) continue

    const armOverrides = new Map<string, ImpactStep['arm']>()
    for (const ex of carryingExchanges) armOverrides.set(ex.exchangeId, 'probe')
    if (citeOob(mintId) && !armOverrides.has(mintId!)) armOverrides.set(mintId!, 'setup')
    if (citeOob(derivedWaitId) && !armOverrides.has(derivedWaitId!))
      armOverrides.set(derivedWaitId!, 'control')
    const baseTranscript = buildTranscript(armOverrides)
    const rawVuln =
      typeof recordField(claim, 'vulnClass') === 'string'
        ? (recordField(claim, 'vulnClass') as string).trim().toLowerCase()
        : ''
    const msg = `${input.title} ${String(recordField(claim, 'message') ?? '')}`.toLowerCase()
    const vulnClass =
      rawVuln && isOobLabel(rawVuln)
        ? rawVuln
        : /\bxxe\b|xml external/.test(msg)
          ? 'xxe'
          : /\bssrf\b|server-side request/.test(msg)
            ? 'ssrf'
            : /webhook/.test(msg)
              ? 'webhook_forgery'
              : 'oob'
    const injectedAtMs = primaryCarrier?.startedAt ?? oobEvent.injectedAtMs
    const normalizedOobEvent: ReceiptOobEvent = {
      ...oobEvent,
      ...(oobEvent.targetOrigin ? {} : { targetOrigin: primaryCarrier?.origin || input.origin }),
      ...(injectedAtMs !== undefined && oobEvent.injectedAtMs === undefined
        ? { injectedAtMs }
        : {}),
    }
    factLog.recordOobEvent(normalizedOobEvent)
    return {
      receipt: buildOobReceipt({
        vulnClass,
        origin: primaryCarrier?.origin || input.origin,
        ...(primaryCarrier?.method ? { method: primaryCarrier.method.toUpperCase() } : {}),
        ...(primaryCarrier?.pathAndQuery ? { pathAndQuery: primaryCarrier.pathAndQuery } : {}),
        exchangeIds,
        oobEventId: normalizedOobEvent.id,
        claimedDelta:
          `${input.title} — host-verified out-of-band callback (${normalizedOobEvent.id}) delivered after canary injection.`.slice(
            0,
            1200,
          ),
        ...(injectedAtMs !== undefined ? { injectedAtMs } : {}),
      }),
      transcript: { ...baseTranscript, oobEvents: [normalizedOobEvent] },
      factLog,
      armOverrides,
    }
  }

  return null
}
