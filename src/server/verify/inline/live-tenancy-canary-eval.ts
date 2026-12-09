/**
 * Live tenancy-canary evaluation (layer `verify`): builds the host mint ledger from host-recorded exchanges + grant
 * persona markers, selects the victim mint / anchor / readback pair, and evaluates fail-closed through
 * `createKernel().evaluateTenancyCanary`. Split out of `live-tenancy-verifier.ts` (single-read file diet).
 */
import {
  createKernel,
  type HostCanaryMintRecord,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../../kernel/index.ts'
import { decodeRequestArgsMeta, extractSelectorValues } from '../../protocol/operation-ir.ts'
import { isKernelEligibleVictimMint, selectKernelEligibleMint } from './canary-mint-selector.ts'
import {
  afterReadFor,
  fallbackTenancyMode,
  isSemanticReadProbe,
  pickTenancyReadbackPair,
} from './live-tenancy-write-readback.ts'
import { isTenancyReadbackCandidate } from './live-tenancy-opaque-readback.ts'
import {
  findAttackerBaselineExchange,
  isBindableCreateResponse,
  isCleanEmptyQueryGet,
  isValidBaselineId,
  sameConcretePathAndQuery,
  TENANCY_MUT_CANARY_RE as TENANCY_CANARY_RE,
} from './live-tenancy-baseline-helpers.ts'
import { resolveSecondaryFkBinding } from './live-tenancy-secondary-fk-binding.ts'
import {
  baselineIdsOf,
  bindMintSite,
  buildOwnScopes,
  buildReceiptRow,
  decodeEx,
  exchangeTextHas,
  isNamedTenant,
  norm,
  pathOnly,
  pickTruthy,
  priorGrantsOf,
  scopeExchangesOf,
  type HostPersonaIdentity,
  type LiveTenancyVerificationOutcome,
  type LiveTenancyVerifierInput,
  type OwnScopeOf,
} from './live-tenancy-verifier-shared.ts'

function findVictimSeedExchange(
  allExchanges: readonly TenancyCanaryExchange[],
  ownerPersona: string,
  ownerTenant: string,
  marker: string,
  probeSeq: number,
  ownerExchangeId?: string,
): TenancyCanaryExchange | undefined {
  const byPersona = (ex: TenancyCanaryExchange) =>
    ownerPersona
      ? norm(ex.actorPersona) === norm(ownerPersona)
      : norm(ex.actorTenant) === norm(ownerTenant)
  const byTenant = (ex: TenancyCanaryExchange) =>
    isNamedTenant(ownerTenant) && norm(ex.actorTenant) === norm(ownerTenant)
  const search = (
    matchActor: (ex: TenancyCanaryExchange) => boolean,
  ): TenancyCanaryExchange | undefined => {
    const okBefore = (ex: TenancyCanaryExchange) =>
      matchActor(ex) &&
      (ex.seq ?? 0) < probeSeq &&
      isBindableCreateResponse(ex.status, ex.responseHeaders)
    return (
      allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'req')) ??
      allExchanges.find(
        ex =>
          ex.exchangeId === (ownerExchangeId || null) &&
          okBefore(ex) &&
          exchangeTextHas(ex, marker, 'any'),
      ) ??
      allExchanges.find(ex => okBefore(ex) && exchangeTextHas(ex, marker, 'res'))
    )
  }
  return search(byPersona) ?? (ownerPersona ? search(byTenant) : undefined)
}

function buildHostMintLedger(
  allExchanges: readonly TenancyCanaryExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: TenancyCanaryExchange,
  explicit: readonly HostCanaryMintRecord[],
  ownerExchangeId: string | undefined,
  ownScopeOf: OwnScopeOf,
): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = [],
    idxByKey = new Map<string, number>(),
    probeSeq = probe.seq ?? Number.MAX_SAFE_INTEGER
  const bindExplicit = (m: HostCanaryMintRecord): HostCanaryMintRecord => {
    let rec = m
    if (!rec.ownerPersona || !isNamedTenant(rec.ownerTenant)) {
      const firstSub =
        rec.purpose === 'victim_seed'
          ? (allExchanges.find(
              ex =>
                ex.actorPersona !== null &&
                isNamedTenant(ex.actorTenant) &&
                (ex.seq ?? 0) < probeSeq &&
                isBindableCreateResponse(ex.status, ex.responseHeaders) &&
                exchangeTextHas(ex, rec.canary, 'req'),
            ) ??
            allExchanges.find(
              ex =>
                ex.actorPersona !== null &&
                isNamedTenant(ex.actorTenant) &&
                (ex.seq ?? 0) < probeSeq &&
                ex.status >= 200 &&
                ex.status < 300 &&
                exchangeTextHas(ex, rec.canary, 'res'),
            ))
          : allExchanges.find(
              ex =>
                ex.actorPersona !== null &&
                isNamedTenant(ex.actorTenant) &&
                exchangeTextHas(ex, rec.canary, 'req'),
            )
      if (firstSub && firstSub.actorPersona && isNamedTenant(firstSub.actorTenant)) {
        const owned = {
          ...rec,
          ownerPersona: firstSub.actorPersona,
          ownerTenant: norm(firstSub.actorTenant),
        }
        rec =
          rec.purpose === 'victim_seed' && !rec.mintedInExchangeId
            ? bindMintSite(owned, firstSub)
            : owned
      }
    }
    if (
      (rec.purpose === 'victim_seed' || rec.purpose === 'victim_baseline_id') &&
      !rec.mintedInExchangeId &&
      isNamedTenant(rec.ownerTenant)
    ) {
      const seedEx =
        rec.purpose === 'victim_baseline_id'
          ? allExchanges.find(
              ex =>
                (rec.ownerPersona
                  ? norm(ex.actorPersona) === norm(rec.ownerPersona)
                  : norm(ex.actorTenant) === norm(rec.ownerTenant)) &&
                (ex.seq ?? 0) < probeSeq &&
                ex.status >= 200 &&
                ex.status < 300 &&
                isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona)) &&
                baselineIdsOf(ex).includes(rec.canary),
            )
          : findVictimSeedExchange(
              allExchanges,
              rec.ownerPersona,
              rec.ownerTenant,
              rec.canary,
              probeSeq,
              ownerExchangeId,
            )
      const owner = seedEx?.actorPersona ? { ownerPersona: seedEx.actorPersona } : {}
      if (seedEx) rec = bindMintSite({ ...rec, ...owner }, seedEx)
    }
    return rec
  }
  for (const raw of explicit) {
    if (
      raw.purpose === 'victim_baseline_id'
        ? !isValidBaselineId(raw.canary)
        : !TENANCY_CANARY_RE.test(raw.canary)
    )
      continue
    const bound = bindExplicit(raw)
    const key = `${bound.purpose}|${bound.canary}|${norm(bound.ownerTenant)}`
    if (!idxByKey.has(key)) {
      idxByKey.set(key, out.length)
      out.push(bound)
    }
  }
  // Harvest `victim_baseline_id` entries from prior victim 2xx clean unfiltered reads (REST empty-query GET, empty-input tRPC query, unfiltered
  // GraphQL query); ids come from the decoded protocol payload when no parsed JSON body was recorded (C21).
  const probeTenantNorm = norm(probe.actorTenant)
  for (const ex of allExchanges) {
    if (
      (ex.seq ?? 0) >= probeSeq ||
      ex.actorPersona === null ||
      !isNamedTenant(ex.actorTenant) ||
      norm(ex.actorTenant) === probeTenantNorm
    )
      continue
    if (
      ex.status < 200 ||
      ex.status >= 300 ||
      !isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona))
    )
      continue
    for (const id of baselineIdsOf(ex)) {
      const key = `victim_baseline_id|${id}|${norm(ex.actorTenant)}`
      if (idxByKey.has(key)) continue
      idxByKey.set(key, out.length)
      const seed = {
        canary: id,
        ownerPersona: ex.actorPersona,
        ownerTenant: norm(ex.actorTenant),
        purpose: 'victim_baseline_id' as const,
      }
      out.push(bindMintSite(seed, ex))
    }
  }
  for (const ident of new Map([...dir.values()].map(i => [i.handle, i] as const)).values()) {
    if (!ident.tenant) continue
    for (const marker of ident.canaryMarkers) {
      if (!TENANCY_CANARY_RE.test(marker)) continue
      const isAttackerTenant =
        probe.actorTenant !== null && ident.tenant === norm(probe.actorTenant)
      const purpose: HostCanaryMintRecord['purpose'] = isAttackerTenant
        ? 'attacker_mutation'
        : 'victim_seed'
      const key = `${purpose}|${marker}|${ident.tenant}`
      const existingIdx = idxByKey.get(key)
      if (existingIdx !== undefined) {
        if (purpose === 'victim_seed' && !out[existingIdx]!.mintedInExchangeId)
          out[existingIdx] = bindExplicit(out[existingIdx]!)
        continue
      }
      const rec = bindExplicit({
        canary: marker,
        ownerPersona: ident.handle,
        ownerTenant: ident.tenant,
        purpose,
      })
      idxByKey.set(key, out.length)
      out.push(rec)
    }
  }
  return out
}

export function evaluateLiveTenancyCanary(
  input: LiveTenancyVerifierInput,
  allExchanges: readonly TenancyCanaryExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  probe: TenancyCanaryExchange,
): LiveTenancyVerificationOutcome {
  const probeDec = decodeEx(probe)
  const scoped = input.scopedMintLedger ? new Set(input.scopedMintLedger.map(m => m.canary)) : null
  const ownScopeOf = buildOwnScopes(input.personas, dir, scopeExchangesOf(allExchanges))
  const explicitMints = input.scopedMintLedger ?? input.hostMintLedger ?? []
  const hostMintLedger = buildHostMintLedger(
    allExchanges,
    dir,
    probe,
    explicitMints,
    input.ownerExchangeId,
    ownScopeOf,
  )
  const explicitOwner = input.ownerExchangeId
    ? allExchanges.find(ex => ex.exchangeId === input.ownerExchangeId)
    : undefined
  const actor = norm(probe.actorTenant),
    isVictim = (t: string | null | undefined) => isNamedTenant(t) && norm(t) !== actor
  const victimSeeds = hostMintLedger.filter(
    m => m.purpose === 'victim_seed' && isVictim(m.ownerTenant),
  )
  const attackerMuts = hostMintLedger.filter(
    m => m.purpose === 'attacker_mutation' && norm(m.ownerTenant) === actor,
  )
  const probeIsRead = isSemanticReadProbe({
    decoded: probeDec.req,
    method: probe.method,
    victimSeedCanaries: victimSeeds.map(m => m.canary),
    attackerMutationCanaries: attackerMuts.map(m => m.canary),
    has: (t, sc) => exchangeTextHas(probe, t, sc),
  }) // POST read: no verb-force
  // Secondary-FK writes are judged ONLY on the caller's explicit binding (looked up by id); never inferred from the body.
  const secFkRes =
    input.mode === 'secondary_fk_write' || input.secondaryFkBinding
      ? resolveSecondaryFkBinding(input.secondaryFkBinding, allExchanges, hostMintLedger, probe)
      : null
  const secFk = secFkRes?.ok ? secFkRes : null
  const mode = secFk
    ? 'secondary_fk_write'
    : fallbackTenancyMode(input.mode, probeIsRead, probe.method)
  const victimMints = hostMintLedger.filter(
    m =>
      isVictim(m.ownerTenant) &&
      (m.purpose === 'victim_seed' ||
        ((mode === 'read' || mode === 'secondary_fk_write') && m.purpose === 'victim_baseline_id')),
  )
  const reject =
    secFkRes && !secFkRes.ok
      ? secFkRes
      : !secFk && victimMints.length === 0
        ? {
            rejectedBy: 'missing_victim_seed_canary',
            reason: `no host-minted victim_seed canary exists for a tenant other than probe actor tenant "${probe.actorTenant ?? 'unknown'}"`,
          }
        : null
  if (reject) {
    return {
      confirmed: false,
      oracleId: 'tenancy_canary',
      rejectedBy: reject.rejectedBy,
      reason: reject.reason,
      vulnClass: 'cross_tenant_data_access',
      operationKey: probeDec.req.operationKey,
      exchangeIds: [probe.exchangeId],
      evidence: {
        oracleId: 'tenancy_canary',
        mode: secFkRes ? 'secondary_fk_write' : mode,
        kernelConfirmed: false,
        ...(probe.actorTenant ? { attackerTenant: probe.actorTenant } : {}),
      },
    }
  }
  const readbackDeps = {
    echoes: (ex: TenancyCanaryExchange, c: string) => exchangeTextHas(ex, c, 'res'),
    requestHas: (ex: TenancyCanaryExchange, c: string) => exchangeTextHas(ex, c, 'req'),
  }
  const findAnchorForMint = (mint: HostCanaryMintRecord): TenancyCanaryExchange | undefined => {
    if (mint.purpose === 'victim_baseline_id') {
      const isCleanVictimGet = (ex: TenancyCanaryExchange) =>
        norm(ex.actorPersona) === norm(mint.ownerPersona) &&
        (ex.seq ?? 0) < (probe.seq ?? 0) &&
        ex.status >= 200 &&
        ex.status < 300 &&
        isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona)) &&
        baselineIdsOf(ex).includes(mint.canary)
      if (explicitOwner && isCleanVictimGet(explicitOwner)) return explicitOwner
      const byMintId = allExchanges.find(
        ex => ex.exchangeId === mint.mintedInExchangeId && isCleanVictimGet(ex),
      )
      if (byMintId) return byMintId
      return [...allExchanges].reverse().find(isCleanVictimGet)
    }
    if (
      explicitOwner &&
      norm(explicitOwner.actorPersona) === norm(mint.ownerPersona) &&
      exchangeTextHas(explicitOwner, mint.canary, 'any')
    )
      return explicitOwner
    if (mode === 'read') {
      return (
        allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId) ??
        allExchanges.find(
          ex =>
            norm(ex.actorPersona) === norm(mint.ownerPersona) &&
            (ex.seq ?? 0) < (probe.seq ?? 0) &&
            exchangeTextHas(ex, mint.canary, 'any'),
        )
      )
    }
    const victimReadsBefore = allExchanges.filter(
      ex =>
        norm(ex.actorPersona) === norm(mint.ownerPersona) &&
        (ex.seq ?? 0) < (probe.seq ?? 0) &&
        isTenancyReadbackCandidate(ex, mint.canary, decodeEx(ex).req, readbackDeps),
    )
    for (const before of [...victimReadsBefore].reverse()) {
      if (
        allExchanges.some(
          a =>
            norm(a.actorPersona) === norm(before.actorPersona) &&
            (a.seq ?? 0) > (probe.seq ?? 0) &&
            sameConcretePathAndQuery(before, a),
        )
      )
        return before
    }
    return (
      victimReadsBefore[victimReadsBefore.length - 1] ??
      allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId)
    )
  }
  const opMetaCache = new Map<TenancyCanaryExchange, { transport: string; operationKey: string }>()
  const opMetaOf = (ex: TenancyCanaryExchange) =>
    opMetaCache.get(ex) ??
    opMetaCache
      .set(ex, (({ transport, operationKey }) => ({ transport, operationKey }))(decodeEx(ex).req))
      .get(ex)!
  const findAfterForAnchor = (anc: TenancyCanaryExchange) =>
    afterReadFor(allExchanges, probe, anc, opMetaOf)
  const seedMints = victimMints.filter(m => m.purpose === 'victim_seed'),
    baselineMints = victimMints.filter(m => m.purpose === 'victim_baseline_id')
  const probeSelectorIds = new Set([
    ...pathOnly(probe.path).split('/'),
    ...Object.values(probe.query ?? {}),
    ...(extractSelectorValues(
      decodeRequestArgsMeta(
        {
          origin: probe.origin,
          method: probe.method,
          path: probe.path,
          ...(probe.query ? { query: probe.query } : {}),
          ...(probe.requestHeaders ? { headers: probe.requestHeaders } : {}),
          ...(probe.requestBody !== undefined ? { body: probe.requestBody } : {}),
        },
        probeDec.req,
      ).args,
      true,
    ) ?? []),
  ]) // C5-P1: exact id values in path segments, query, JSON body, GraphQL variables/inline args and tRPC input
  const probeTargetsBaseline = (m: HostCanaryMintRecord): boolean =>
      probeSelectorIds.has(m.canary) || exchangeTextHas(probe, m.canary, 'res'),
    boundFirst = (ms: readonly HostCanaryMintRecord[]): HostCanaryMintRecord | undefined =>
      ms.find(m => Boolean(m.mintedInExchangeId))
  const attackerBaselineFor = (
    anc: TenancyCanaryExchange,
    victimId: string,
  ): TenancyCanaryExchange | undefined =>
    findAttackerBaselineExchange(
      allExchanges,
      anc,
      probe,
      norm(probe.actorTenant),
      victimId,
      ownScopeOf,
    )
  const targetedBaseline = (): HostCanaryMintRecord | undefined =>
    baselineMints.find(m => {
      const anc = findAnchorForMint(m)
      return Boolean(anc && probeTargetsBaseline(m) && attackerBaselineFor(anc, m.canary))
    }) ?? baselineMints.find(m => probeTargetsBaseline(m) && findAnchorForMint(m) !== undefined)
  const anchored = (m: HostCanaryMintRecord): boolean => findAnchorForMint(m) !== undefined
  const withAfter = (m: HostCanaryMintRecord): boolean => {
    const anc = findAnchorForMint(m)
    return Boolean(anc && (mode === 'read' || findAfterForAnchor(anc)))
  }
  const readEchoedSeed = (m: HostCanaryMintRecord): boolean =>
    mode === 'read' &&
    m.purpose === 'victim_seed' &&
    exchangeTextHas(probe, m.canary, 'res') &&
    anchored(m)
  // C11-F3: on a read, an anchored seed absent from the probe data (unrelated route / world seed) never shadows a probe-targeted baseline id.
  let selectedMint = secFk
    ? secFk.victimMint
    : scoped
      ? victimMints.find(m => scoped.has(m.canary))
      : ((explicitOwner
          ? seedMints.find(m => exchangeTextHas(explicitOwner, m.canary, 'any'))
          : undefined) ??
        seedMints.find(readEchoedSeed) ??
        (mode === 'read' ? targetedBaseline() : undefined) ??
        seedMints.find(withAfter) ??
        seedMints.find(anchored) ??
        targetedBaseline() ??
        // C5-P1: an unbound seed mint never shadows a bound baseline mint
        boundFirst(seedMints) ??
        boundFirst(baselineMints) ??
        seedMints[0] ??
        baselineMints[0])
  // A low-entropy victim canary (any seed; a baseline id outside read mode) is a certain kernel entropy reject: swap in an eligible mint,
  // keeping the C11-F3 read order (probe-echoed seed, then probe-targeted baseline id, then any anchored mint).
  if (!secFk && selectedMint && !isKernelEligibleVictimMint(mode, selectedMint)) {
    const tb = mode === 'read' ? targetedBaseline() : undefined
    selectedMint = selectKernelEligibleMint({
      mode,
      selected: selectedMint,
      candidates: [...seedMints, ...baselineMints],
      preferences: [readEchoedSeed, m => m === tb, withAfter, anchored],
    })
  }
  const anchor = secFk
    ? secFk.victimSetupExchange
    : selectedMint
      ? findAnchorForMint(selectedMint)
      : explicitOwner
  const attackerBaselineExchange = secFk
    ? secFk.attackerBaselineExchange
    : selectedMint?.purpose === 'victim_baseline_id' && anchor
      ? attackerBaselineFor(anchor, selectedMint.canary)
      : undefined
  const { beforeRead, afterRead } = pickTenancyReadbackPair({
    mode,
    allExchanges,
    probe,
    anchor,
    secFk,
    canary: selectedMint?.canary ?? '',
    isRead: ex => decodeEx(ex).req.isReadOperation,
    ...readbackDeps,
    metaOf: opMetaOf,
    probeOpKey: probeDec.req.operationKey,
    mintedInExchangeId: selectedMint?.mintedInExchangeId,
  })
  const mutationMint =
    mode === 'write' || mode === 'secondary_fk_write'
      ? (attackerMuts.find(m => exchangeTextHas(probe, m.canary, 'req')) ?? attackerMuts[0])
      : undefined
  const shouldRebindMint = Boolean(
    selectedMint &&
    anchor &&
    (!selectedMint.mintedInExchangeId ||
      (selectedMint.purpose === 'victim_baseline_id' &&
        selectedMint.mintedInExchangeId !== anchor.exchangeId)),
  )
  const boundSelected =
    shouldRebindMint && selectedMint && anchor ? bindMintSite(selectedMint, anchor) : selectedMint
  const isDupBaseline = (m: HostCanaryMintRecord): boolean =>
    boundSelected?.purpose === 'victim_baseline_id' &&
    m.purpose === 'victim_baseline_id' &&
    m.canary === boundSelected.canary
  const effectiveLedger = boundSelected
    ? [boundSelected, ...hostMintLedger.filter(m => m !== selectedMint && !isDupBaseline(m))]
    : hostMintLedger
  selectedMint = boundSelected
  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId
    ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId)
    : undefined
  const controlExchanges = [
    ...(explicitControl ? [explicitControl] : []),
    ...allExchanges.filter(
      ex =>
        ex.exchangeId !== probe.exchangeId &&
        ex.exchangeId !== anchor?.exchangeId &&
        (ex.actorPersona === null ||
          (ex.actorTenant !== null &&
            ex.actorTenant !== probe.actorTenant &&
            ex.actorTenant !== anchor?.actorTenant)),
    ),
  ]
  const kernelInput: TenancyCanaryInput = {
    mode,
    victimCanary: selectedMint?.canary ?? '',
    ...(mutationMint ? { mutationCanary: mutationMint.canary } : {}),
    ...(secFk ? { secondaryFkField: secFk.secondaryFkField } : {}),
    hostMintLedger: effectiveLedger,
    ...((mode === 'read' || mode === 'secondary_fk_write') && anchor
      ? { victimSetupExchange: anchor }
      : {}),
    ...(attackerBaselineExchange ? { attackerBaselineExchange } : {}),
    ...(beforeRead ? { beforeReadExchange: beforeRead } : {}),
    probeExchange: probe,
    ...(afterRead ? { afterReadExchange: afterRead } : {}),
    controlExchanges,
    anonExchanges,
    transcript: allExchanges,
    ...priorGrantsOf(input, allExchanges, dir),
  }
  const verdict = createKernel().evaluateTenancyCanary(kernelInput)
  input.onTenancyCanaryEvaluated?.(kernelInput, verdict)
  const citedIds = [
    verdict.evidence.controlExchangeId ?? '',
    anchor?.exchangeId ?? '',
    attackerBaselineExchange?.exchangeId ?? '',
    beforeRead?.exchangeId ?? '',
    probe.exchangeId,
    afterRead?.exchangeId ?? '',
  ].filter(Boolean)
  const receiptRow = verdict.confirmed
    ? buildReceiptRow({
        confirmed: verdict.confirmed,
        vulnClass: 'cross_tenant_data_access',
        oracleId: 'tenancy_canary',
        probe,
        exchangeIds: citedIds,
        reason: verdict.reason,
        observed: `${verdict.evidence.attackerTenant ?? 'attacker'} performed cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} exposing/mutating ${verdict.evidence.victimTenant ?? 'victim'} host-minted canary`,
        expected: `Cross-tenant ${mode} on ${verdict.operationKey ?? probe.path} denied (403/404) like anonymous control ${verdict.evidence.controlExchangeId ?? 'control'}`,
      })
    : undefined
  return {
    confirmed: verdict.confirmed,
    oracleId: 'tenancy_canary',
    rejectedBy: verdict.rejectedBy,
    reason: verdict.reason,
    vulnClass: 'cross_tenant_data_access',
    operationKey: verdict.operationKey,
    exchangeIds: citedIds,
    ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      oracleId: 'tenancy_canary',
      mode: verdict.mode,
      kernelConfirmed: verdict.confirmed,
      ...pickTruthy(verdict.evidence, {
        victimTenant: 'victimTenant',
        attackerTenant: 'attackerTenant',
        controlExchangeId: 'controlExchangeId',
      }),
    },
  }
}
