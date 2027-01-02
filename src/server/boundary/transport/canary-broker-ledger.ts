/**
 * `CanaryBroker` hit-ledger layer: minted canary / second-order marker registries, bounded in-memory
 * hits, and hit promotion into the durable OOB relay. DB-backed minting, checks, and the OOB promotion
 * itself stay in the `canary-broker.ts` facade.
 */
import { randomBytes } from 'node:crypto'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../../run-safety-budgets.ts'
import type { StageResult } from '../../core/result/stage-result.ts'
import { assertValidRunId } from '../../run-context.ts'
import { CanaryBrokerListenerBase } from './canary-broker-listeners.ts'
import { reportCanaryStageFailure } from './canary-broker-second-order.ts'
import { dnsCallbackTokenOf, dnsTypeNameOf } from './canary-broker-dns.ts'
import { callbackCaptureNotices, labRunIdOfScan } from './canary-broker-egress-capture.ts'
import type { AttestedLabDnsQuery, LabDnsSink } from './canary-broker-lab-dns.ts'
import { captureEvaluatedProductHit } from './canary-broker-product-witness.ts'
import type {
  CanaryHit,
  CanaryImdsTarget,
  CanaryInternalSentinel,
  CanaryRedirectCarrier,
  CanaryStore,
  MintedCanary,
  MintedSecondOrderCanary,
  SecondOrderStore,
} from './canary-broker-types.ts'

/**
 * Mint-time role of a canary carrier: `live` = a routable broker callback (every `mintCanary` / readback / IMDS
 * token), `inert` = the non-fetching control twin `issueInertToken` hands out as a non-routable `.invalid` URL,
 * `internal` = an internal sentinel root served only by the dedicated internal listener (never a kernel arm).
 */
export type CanaryCarrierRole = 'live' | 'inert' | 'internal'

interface MintedMeta {
  id: string
  runId: string
  label: string
  origin: string | null
  storage?: CanaryStore | SecondOrderStore | undefined
  createdAt: number
  carrierRole: CanaryCarrierRole
}

interface MintedSecondOrderMeta {
  id?: string | undefined
  runId: string
  assignmentId: string
  injectedOrigin: string
  injectedEndpoint: string
  injectedParam: string
  injectedPersona: string | null
  storage?: CanaryStore | SecondOrderStore | undefined
}

/**
 * One broker token's random digest: `TYPED_STATE_DELTA_ENTROPY_BAR_BITS` (128) bits straight from the CSPRNG, hex
 * encoded whole (32 digits) with no digest truncation, so every minted carrier clears the causal kernel's registered
 * host-canary entropy bar. The wire grammar (`canary-broker-callback.ts`) matches exactly this width.
 */
const mintFullWidthCanaryDigest = (): string =>
  randomBytes(TYPED_STATE_DELTA_ENTROPY_BAR_BITS / 8).toString('hex')

/** A live broker canary token (`kovo-canary-<128-bit hex>`); custody is exact `minted` ledger membership only. */
export const mintCanaryTokenValue = (): string => `kovo-canary-${mintFullWidthCanaryDigest()}`

const maxHitsPerToken = 50
export const maxTrackedTokens = 5_000

export abstract class CanaryBrokerLedgerBase
  extends CanaryBrokerListenerBase
  implements LabDnsSink
{
  protected abstract readonly defaultStorage: CanaryStore | SecondOrderStore | undefined
  protected readonly minted = new Map<string, MintedMeta>()
  protected readonly mintedSecondOrder = new Map<string, MintedSecondOrderMeta>()
  protected readonly hitsByToken = new Map<string, CanaryHit[]>()

  /**
   * Promote one OOB sighting (canary row, second-order markers, durable relay). Implemented by the
   * facade, which owns the storage writes; faults are returned and reported, never swallowed.
   */
  protected abstract promoteOobPayload(
    payload: Record<string, unknown>,
    fallbackStorage: CanaryStore | SecondOrderStore | undefined,
  ): StageResult<'promoted'>

  /** DB-backed minting stays in the `canary-broker.ts` facade. */
  abstract mintCanary(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): MintedCanary

  /** FIFO-evict the oldest minted canary (and its listener response plan) once the in-memory cap is reached. */
  protected evictOldestMintedAtCapacity(): void {
    if (this.minted.size < maxTrackedTokens) return
    const oldestKey = this.minted.keys().next().value
    if (!oldestKey) return
    this.minted.delete(oldestKey)
    this.dropResponsePlan(oldestKey)
  }

  /**
   * SSRF readback canary: a normal OOB token whose listener body (`/r/<token>`) is a fresh per-token 128-bit
   * hex `responseSecret`, so a target echoing it back proves it fetched this exact URL. Hits carry a
   * `readback_served` receipt attesting sha256(responseSecret).
   */
  issueReadbackToken(
    runId: string,
    label: string,
    origin?: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): MintedCanary & { responseSecret: string; responseBodyMode: 'secret_readback' } {
    return this.attachReadbackPlan(this.mintCanary(runId, label, origin, options))
  }

  /**
   * Per-run air-gapped simulated IMDS (v1 GET + v2 `PUT /latest/api/token`) served by the local listener with
   * synthetic credentials whose `Token` is the run's `imdsCanaryToken` (zero real credentials or cloud calls).
   * Fetching `credentialsUrl` records an `imds_hit` receipt attesting sha256(imdsCanaryToken). Returns `null`
   * when no isolated private/internal metadata base exists (`imdsBaseUrl() === null`).
   */
  getImdsMetadataTarget(
    runId: string,
    options?: { storage?: CanaryStore | SecondOrderStore; assignmentId?: string },
  ): CanaryImdsTarget | null {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.getImdsMetadataTarget')
    const baseUrl = this.imdsBaseUrl()
    if (!baseUrl) return null
    const existing = this.imdsTargets.get(validRunId)
    if (existing && this.responsePlans.has(existing.token)) {
      if (existing.metadataBaseUrl.startsWith(`${baseUrl}/i/`)) return existing
      this.dropResponsePlan(existing.token)
    }
    const minted = this.mintCanary(validRunId, 'imds-metadata', undefined, options)
    const target = this.attachImdsPlan(minted, baseUrl)
    this.imdsTargets.set(validRunId, target)
    return target
  }

  /**
   * A FRESH simulated IMDS sentinel per call (unlike the run-shared `getImdsMetadataTarget`): one probe's
   * `/i/<sentinel>/<carrier>/latest/...` carrier, so an earlier probe's `imds_hit` never lands on a later probe's
   * sentinel (the kernel voids a sentinel with any hit outside the probe window). Served only under its own
   * `/i/<sentinel>` root, never the bare `/latest/...` route. Returns `null` without an isolated metadata base.
   */
  issueImdsCarrierSentinel(runId: string, label: string, origin?: string): CanaryImdsTarget | null {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.issueImdsCarrierSentinel')
    const baseUrl = this.imdsBaseUrl()
    return baseUrl ? this.attachImdsPlan(this.mintCanary(validRunId, label, origin), baseUrl) : null
  }

  /**
   * Inert control twin: a run-bound token recorded `inert` in its mint custody record, handed out inside a
   * non-routable `https://<token>.invalid/` URL (RFC 6761: never resolves), so a target that only accepts URL-shaped
   * values processes the control exactly like the live probe while it can never call the broker back.
   */
  issueInertToken(
    runId: string,
    label: string,
    origin?: string,
  ): { readonly token: string; readonly url: string } {
    const { token } = this.mintCanary(runId, label, origin)
    const meta = this.minted.get(token)
    if (!meta)
      throw new Error('CanaryBroker.issueInertToken: minted token missing from the registry')
    meta.carrierRole = 'inert'
    return { token, url: `https://${token}.invalid/` }
  }

  /**
   * Internal sentinel (`carrier: 'internal'`) on the dedicated internal listener: ANY method on
   * `<sentinelBaseUrl>/<carrier>[/*]` with a same-run carrier token returns a fresh 128-bit hex `responseSecret`
   * and records an `internal_hit` receipt (sha256(responseSecret)); wrong-run / unknown tokens 404 with no receipt.
   * Carries the host-verified address class. Returns `null` without an isolated private/internal base.
   */
  issueInternalSentinel(
    runId: string,
    label: string,
    origin?: string,
  ): CanaryInternalSentinel | null {
    const validRunId = assertValidRunId(runId, 'CanaryBroker.issueInternalSentinel')
    const baseUrl = this.imdsBaseUrl()
    if (!baseUrl) return null
    const minted = this.mintCanary(validRunId, label, origin)
    const meta = this.minted.get(minted.token)
    if (!meta)
      throw new Error('CanaryBroker.issueInternalSentinel: minted token missing from the registry')
    meta.carrierRole = 'internal'
    const responseSecret = randomBytes(16).toString('hex')
    this.responsePlans.set(minted.token, {
      mode: 'internal_sentinel',
      runId: validRunId,
      secret: responseSecret,
    })
    const sentinelBaseUrl = `${baseUrl}/s/${minted.token}`
    return {
      ...minted,
      ...this.addressClass(),
      httpUrl: sentinelBaseUrl,
      url: sentinelBaseUrl,
      responseSecret,
      responseBodyMode: 'secret_readback',
      sentinelBaseUrl,
    }
  }

  /**
   * `carrier: 'redirect'`: a live token whose external callback the listener answers with a 3xx into a fresh per-mint
   * internal sentinel (`Location: <sentinelBaseUrl>/<token>`, `redirect_served` receipt = sha256(sentinel token)).
   * Returns ONLY the external callback URL: the sentinel stays host-held (run-wide custody), so neither the agent nor
   * any request plane ever carries it. Null without an isolated private/internal base.
   */
  issueRedirectCarrier(
    runId: string,
    label: string,
    origin?: string,
  ): CanaryRedirectCarrier | null {
    const sentinel = this.issueInternalSentinel(runId, `${label}-sentinel`, origin)
    if (!sentinel) return null
    const live = this.mintCanary(sentinel.runId, label, origin)
    this.redirectPlans.set(live.token, {
      runId: live.runId,
      sentinel: sentinel.token,
      location: `${sentinel.sentinelBaseUrl}/${live.token}`,
    })
    return { token: live.token, httpUrl: live.httpUrl }
  }

  /** Host-held internal sentinel a live `redirect` carrier of `runId` names (host custody only), else null. */
  redirectSentinelOf(token: string, runId: string): string | null {
    const plan = this.redirectPlans.get(token.trim().toLowerCase())
    return plan?.runId === runId ? plan.sentinel : null
  }

  /**
   * Mint-time custody role of a token `runId` minted (custody record), else null (unknown / foreign-run token).
   * `live` / `inert` are kernel arm roles; an `internal` sentinel root is a boundary target whose `internal_hit`
   * receipts feed the kernel's boundary tiers, never a probe or control arm.
   */
  carrierRoleOf(token: string, runId: string): CanaryCarrierRole | null {
    const meta = this.minted.get(token.trim().toLowerCase())
    if (!meta || meta.runId !== runId) return null
    return meta.carrierRole
  }

  protected mintedRunId(token: string): string | null {
    return this.minted.get(token)?.runId ?? null
  }

  protected callbackRunId(token: string): string | null {
    return this.minted.get(token)?.runId ?? this.mintedSecondOrder.get(token)?.runId ?? null
  }

  /** Report a hit's capture bounds and served-secret echoes (digests only) on its run. Never silent. */
  private reportCaptureNotices(
    hit: CanaryHit,
    storage: CanaryStore | SecondOrderStore | undefined,
    runId: string | null,
  ): void {
    for (const notice of callbackCaptureNotices(hit)) {
      if (storage) storage.event(runId, notice.kind, notice.message, notice.detail)
      else
        process.emitWarning(notice.message, {
          code: 'KOVO_CANARY_CALLBACK_CAPTURE',
          detail: notice.kind,
        })
    }
  }

  protected appendHit(hit: CanaryHit, options?: { ipRateLimitChecked?: boolean }) {
    if (!options?.ipRateLimitChecked) {
      const rate = this.oobRelayInstance.consumeIpRateLimit(hit.remoteIp, hit.timestamp)
      if (!this.listenerDrops.admit(rate, hit.timestamp).allowed) return
    }
    let list = this.hitsByToken.get(hit.token)
    if (!list) {
      if (this.hitsByToken.size >= maxTrackedTokens) {
        const oldestKey = this.hitsByToken.keys().next().value
        if (oldestKey) this.hitsByToken.delete(oldestKey)
      }
      list = []
      this.hitsByToken.set(hit.token, list)
    }
    if (list.length < maxHitsPerToken) {
      list.push(hit)
    } else {
      // The token's hit list is full: this receipt never reaches `checkCanary`, so its watch is no longer silent.
      this.listenerDrops.record('token_hit_ceiling', hit.timestamp)
    }

    const meta = this.minted.get(hit.token)
    const secondOrderMeta = this.mintedSecondOrder.get(hit.token)
    const storage = meta?.storage ?? secondOrderMeta?.storage ?? this.defaultStorage
    const runId = meta?.runId ?? secondOrderMeta?.runId ?? null
    const payload: Record<string, unknown> = {
      hit,
      hitCount: list.length,
      hits: list.slice(-10),
      ...(meta ? { canaryId: meta.id, canaryRunId: meta.runId } : {}),
      ...(secondOrderMeta
        ? {
            secondOrder: {
              runId: secondOrderMeta.runId,
              assignmentId: secondOrderMeta.assignmentId,
              ...(secondOrderMeta.id ? { id: secondOrderMeta.id } : {}),
            },
          }
        : {}),
    }

    const promoted = this.promoteOobPayload(payload, storage)
    if (promoted.status === 'fault') reportCanaryStageFailure(storage, runId, promoted)
    this.reportCaptureNotices(hit, storage, runId)
  }

  /**
   * Record one container-attested lab DNS query naming a token this broker minted for a run that the peer's lab backs
   * (booted or adopted). An `inert` control is skipped: its `https://<token>.invalid/` URL exists to be looked up and go
   * nowhere, so the lookup alone is not a callback.
   */
  recordLabDnsQuery(query: AttestedLabDnsQuery): void {
    const token = dnsCallbackTokenOf(query.canonicalQname)
    const tokenRunId = token === null ? null : this.callbackRunId(token)
    if (token === null || tokenRunId === null || labRunIdOfScan(tokenRunId) !== query.peer.runId)
      return
    if (this.minted.get(token)?.carrierRole === 'inert') return
    const hit = captureEvaluatedProductHit(
      {
        ...{ kind: 'dns', token, rawQname: query.rawQname, queryType: dnsTypeNameOf(query.qtype) },
        ...{ peer: { kind: 'attested', ...query.peer }, plans: this.responsePlans },
        ...{ remoteIp: query.peerIp, receivedAtMs: this.now() },
      },
      tokenRunId, // the run that holds the token's plans and watched secrets, never the lab's id
    )
    this.appendHit(hit)
  }

  mintSecondOrderCanary(input: {
    runId: string
    assignmentId?: string
    injectedOrigin?: string
    injectedEndpoint?: string
    sourceEndpoint?: string
    injectedParam?: string
    injectedPersona?: string | null
    sourcePersona?: string | null
    storage?: CanaryStore | SecondOrderStore
  }): MintedSecondOrderCanary {
    const validRunId = assertValidRunId(input.runId, 'CanaryBroker.mintSecondOrderCanary')
    const marker = `gn2o_${mintFullWidthCanaryDigest()}`
    // A 128-bit CSPRNG collision is a broken RNG, never a retry: fail closed instead of re-keying a live marker.
    if (this.mintedSecondOrder.has(marker))
      throw new Error(
        'CanaryBroker.mintSecondOrderCanary: 128-bit marker collided with a live ledger entry',
      )

    const assignmentId = input.assignmentId ?? 'canary-broker'
    const injectedOrigin = input.injectedOrigin ?? 'https://second-order.invalid'
    const injectedEndpoint = input.injectedEndpoint ?? input.sourceEndpoint ?? '/'
    const injectedParam = input.injectedParam ?? 'input'
    const injectedPersona = input.injectedPersona ?? input.sourcePersona ?? null
    const storage = input.storage ?? this.defaultStorage

    let id: string | undefined
    if (storage) {
      const row = storage.insertSecondOrderCanary({
        runId: validRunId,
        assignmentId,
        marker,
        injectedOrigin,
        injectedEndpoint,
        injectedParam,
        injectedPersona,
      })
      id = row.id
    }

    if (this.mintedSecondOrder.size >= maxTrackedTokens) {
      const oldestKey = this.mintedSecondOrder.keys().next().value
      if (oldestKey) this.mintedSecondOrder.delete(oldestKey)
    }
    this.mintedSecondOrder.set(marker, {
      id,
      runId: validRunId,
      assignmentId,
      injectedOrigin,
      injectedEndpoint,
      injectedParam,
      injectedPersona,
      storage,
    })
    this.oobRelayInstance.registerCanary({
      token: marker,
      canaryId: id ?? marker,
      runId: validRunId,
      assignmentId,
    })

    const effective = this.effectiveBaseUrl()
    const dnsHost = `${marker}.${this.dnsDomain}`
    const httpUrl = effective ? `${effective}/c/${marker}` : `https://${this.dnsDomain}/c/${marker}`

    return {
      ...(id ? { id } : {}),
      marker,
      runId: validRunId,
      assignmentId,
      injectedOrigin,
      injectedEndpoint,
      injectedParam,
      injectedPersona,
      httpUrl,
      dnsHost,
    }
  }
}
