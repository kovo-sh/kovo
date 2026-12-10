/**
 * Request-broker batch / race-burst execution layer.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import type { NamedSecret } from '../../redact.ts'
import { classifyTargetClass } from '../../target-load-policy.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { quiesceWorkerId } from './broker-origin-quiesce.ts'
import { RaceBarrier } from './transport.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { BrokerHttpBase } from './broker-http.ts'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type PublicAddress,
} from './broker-types.ts'
import type { Grant, RequestBroker } from './broker.ts'

export interface RaceBurstSummary {
  total: number
  statuses: number[]
  statusCounts: Record<string, number>
  distinctBodies: number
  minDurationMs: number
  maxDurationMs: number
  spreadMs: number
}

export interface BrokerRaceBurstResult {
  results: BrokerExchangeResult[]
  summary: RaceBurstSummary
}

/** Batch and race-burst layer of `RequestBroker`. */
export abstract class BrokerRaceBase extends BrokerHttpBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract acquireSlot(
    ...args: Parameters<RequestBroker['acquireSlot']>
  ): ReturnType<RequestBroker['acquireSlot']>
  protected abstract executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']>

  async executeBatch(
    reqs: readonly BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerExchangeResult[]> {
    this.getKillSwitch().assertAllowed(grant.tenantId ?? null)
    signal.throwIfAborted()

    // Check circuit breakers before consuming per-target approvals.
    const uniqueOrigins = new Set<string>()
    for (const req of reqs) {
      let origin: string
      try {
        origin = new URL(req.origin).origin
      } catch {
        continue
      }
      const state = this.health(origin, resolveGrantMaxRps(grant, 5))
      if (this.isCircuitOpen(origin)) {
        throw new BrokerCircuitOpen(origin, state.openReason ?? 'Origin circuit is open.')
      }
      uniqueOrigins.add(origin)
    }

    // H-4: Admit EVERY target individually through RequestAdmissionEngine up-front before releasing
    // any bytes onto the wire, so an unapproved or denied sibling never lets an earlier item send.
    const batchDecision = this.admissionEngine.admitBatch(
      reqs.map(req => this.toAdmissionRequest(req, {}, grant)),
      grant,
      { isRaceBurst: false },
    )
    if (!batchDecision.allowed) {
      const idx = batchDecision.failedIndex
      const failedReq = idx !== null ? reqs[idx] : undefined
      const failedDec =
        idx !== null ? batchDecision.decisions[batchDecision.decisions.length - 1] : undefined
      if (failedReq && failedDec) {
        this.enforceAdmission(
          failedDec,
          {
            pathAndQuery: failedReq.pathAndQuery,
            persona: failedReq.persona ?? failedReq.personaHandle,
            secrets: failedReq.secrets,
            runId: failedReq.runId,
          },
          grant,
        )
      }
      throw new BrokerDenied(batchDecision.reason, batchDecision.reasonCode)
    }

    const preparedList = reqs.map((req, idx) => ({
      req,
      prepared: this.prepareHttpRequest(req, grant, { preAdmitted: batchDecision.decisions[idx] }),
    }))

    return this.withExclusiveBurstQuiesce(
      'batch',
      reqs,
      [...uniqueOrigins],
      grant,
      signal,
      async hopLease => {
        for (const origin of uniqueOrigins) {
          const state = this.health(origin, resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin))
          // Ensure the bucket has enough tokens for a synchronized burst of up to reqs.length
          state.tokens = Math.max(state.tokens, reqs.length)
        }
        const settled = await Promise.allSettled(
          preparedList.map(({ req, prepared }) =>
            this.executePreparedHttp(
              prepared,
              { ...req, leaseToken: hopLease(prepared.initialOrigin) },
              grant,
              signal,
              { bypassConcurrency: false },
            ),
          ),
        )
        const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
        if (failed) throw failed.reason
        return settled.map(r => (r as PromiseFulfilledResult<BrokerExchangeResult>).value)
      },
    )
  }

  async executeRaceBurst(
    requests: readonly BrokerHttpRequest[],
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerRaceBurstResult> {
    this.getKillSwitch().assertAllowed(grant.tenantId ?? null)
    const tier = grant.tier ?? 1
    signal.throwIfAborted()

    // 1. Validate every request up-front through RequestAdmissionEngine (H-4 per-target validation)
    //    before sending any bytes.
    const batchDecision = this.admissionEngine.admitBatch(
      requests.map(req => this.toAdmissionRequest(req, { raceBurst: true }, grant)),
      grant,
      { isRaceBurst: true },
    )
    if (!batchDecision.allowed) {
      const idx = batchDecision.failedIndex
      const failedReq = idx !== null ? requests[idx] : undefined
      const failedDec =
        idx !== null ? batchDecision.decisions[batchDecision.decisions.length - 1] : undefined
      if (failedReq && failedDec) {
        this.enforceAdmission(
          failedDec,
          {
            pathAndQuery: failedReq.pathAndQuery,
            persona: failedReq.persona ?? failedReq.personaHandle,
            secrets: failedReq.secrets,
            runId: failedReq.runId,
          },
          grant,
        )
      }
      throw new BrokerDenied(batchDecision.reason, batchDecision.reasonCode)
    }
    const preparedList = requests.map((req, idx) => ({
      req,
      prepared: this.prepareHttpRequest(req, grant, {
        raceBurst: true,
        preAdmitted: batchDecision.decisions[idx],
      }),
    }))

    const countsByOrigin = new Map<string, number>()
    const hostsToResolve = new Map<
      string,
      {
        hostname: string
        origin: string
        method: string
        path: string
        persona?: string | undefined
        secrets?: readonly NamedSecret[] | undefined
      }
    >()
    for (const { req, prepared } of preparedList) {
      const origin = prepared.initialOrigin
      const state = this.health(
        origin,
        resolveGrantMaxRps(grant, tier === 3 ? 3 : defaultMaxRpsPerOrigin),
      )
      if (state.openReason) throw new BrokerCircuitOpen(origin, state.openReason)
      countsByOrigin.set(origin, (countsByOrigin.get(origin) ?? 0) + 1)
      // Keyed by origin (scheme + host + port): every distinct port is validated (Docker control-port deny).
      if (!hostsToResolve.has(origin)) {
        hostsToResolve.set(origin, {
          hostname: prepared.url.hostname,
          origin,
          method: req.method,
          path: req.pathAndQuery,
          persona: prepared.personaHandle,
          secrets: req.secrets,
        })
      }
    }

    // 2. Synchronize DNS resolution & public-IP checks before releasing the concurrent burst barrier.
    const dnsDeadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)])
    const resolvedByHost = new Map<string, PublicAddress[]>()
    await Promise.all(
      [...hostsToResolve.entries()].map(async ([originKey, ctx]) => {
        const addrs = await this.resolveAndCheckAddresses(
          ctx.hostname,
          grant,
          dnsDeadline,
          ctx.origin,
          {
            method: ctx.method,
            path: ctx.path,
            ...(ctx.persona ? { persona: ctx.persona } : {}),
            secrets: ctx.secrets,
          },
        )
        resolvedByHost.set(originKey, addrs)
      }),
    )
    signal.throwIfAborted()

    // 3. Hold every origin exclusively (siblings wait FIFO at the quiesce barrier), re-check the circuits, then
    //    reserve burst tokens.
    const defaultRps = resolveGrantMaxRps(grant, tier === 3 ? 3 : defaultMaxRpsPerOrigin)
    const origins = [...countsByOrigin.keys()]
    const results = await this.withExclusiveBurstQuiesce(
      'race',
      requests,
      origins,
      grant,
      signal,
      async hopLease => {
        for (const [origin, count] of countsByOrigin) {
          const state = this.health(origin, defaultRps)
          if (state.openReason) throw new BrokerCircuitOpen(origin, state.openReason)
          state.tokens = Math.max(state.tokens, count)
        }
        // HTTP/2 bursts share one pooled connection and release every stream header at the same
        // barrier turn (single-packet / last-byte style). The HTTP/1.1 path ignores the barrier.
        const usesNativeHttp2 = this.transportConfig.http2 && this.options.transport === undefined
        const raceBarrier = usesNativeHttp2 ? new RaceBarrier(preparedList.length) : undefined
        const settled = await Promise.allSettled(
          preparedList.map(({ req, prepared }) =>
            this.executePreparedHttp(
              prepared,
              { ...req, leaseToken: hopLease(prepared.initialOrigin) },
              grant,
              signal,
              {
                bypassConcurrency: false,
                preResolvedAddresses: resolvedByHost.get(prepared.initialOrigin),
                raceBurst: true,
                ...(raceBarrier ? { raceBarrier } : {}),
              },
            ),
          ),
        )
        const failed = settled.find((r): r is PromiseRejectedResult => r.status === 'rejected')
        if (failed) throw failed.reason
        return settled.map(r => (r as PromiseFulfilledResult<BrokerExchangeResult>).value)
      },
    )

    const statuses = results.map(r => r.status)
    const statusCounts: Record<string, number> = {}
    for (const status of statuses) {
      const key = String(status)
      statusCounts[key] = (statusCounts[key] ?? 0) + 1
    }
    const distinctBodies = new Set(results.map(r => r.bodySha256)).size
    const durations = results.map(r => r.durationMs)
    const minDurationMs = durations.length > 0 ? Math.min(...durations) : 0
    const maxDurationMs = durations.length > 0 ? Math.max(...durations) : 0
    const spreadMs = Math.max(0, maxDurationMs - minDurationMs)

    return {
      results,
      summary: {
        total: results.length,
        statuses,
        statusCounts,
        distinctBodies,
        minDurationMs,
        maxDurationMs,
        spreadMs,
      },
    }
  }

  /**
   * C47-MWPI SE-07: run a synchronized burst inside an `EXCLUSIVE_PROVE` origin quiesce window on every origin it
   * touches (replaces the per-origin batch lock): sibling hops wait FIFO until the burst releases instead of
   * failing, and every burst hop carries its origin's lease as `leaseToken` so the per-hop gate
   * (`enterOriginQuiesceHop`) re-enters rather than self-deadlocking. One explicit caller `leaseToken` (shared by the
   * burst's requests) is honored; a burst spanning runs, workers, or leases fails closed.
   */
  private async withExclusiveBurstQuiesce<T>(
    burst: 'race' | 'batch',
    requests: readonly BrokerHttpRequest[],
    origins: readonly string[],
    grant: Grant,
    signal: AbortSignal,
    run: (hopLease: (origin: string) => string) => Promise<T>,
  ): Promise<T> {
    const [runKey, ...otherRuns] = new Set(requests.map(req => this.resolveScopeRunKey(req, grant)))
    const [workerId, ...otherWorkers] = new Set(requests.map(req => quiesceWorkerId(req)))
    const callerLeases = new Set(requests.flatMap(req => (req.leaseToken ? [req.leaseToken] : [])))
    if (
      runKey === undefined ||
      workerId === undefined ||
      otherRuns.length > 0 ||
      otherWorkers.length > 0
    ) {
      throw new BrokerDenied(`A synchronized ${burst} does not bind exactly one run and worker.`)
    }
    if (callerLeases.size > 1) {
      throw new BrokerDenied(`A synchronized ${burst} carries conflicting quiesce leases.`)
    }
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    const targetClassOptions = targetClassOverride !== undefined ? { targetClassOverride } : {}
    const hold = await this.enterOriginQuiesce({
      runKey,
      origins,
      mode: 'EXCLUSIVE_PROVE',
      mutating: requests.some(req => !isSafeMethod(req.method)),
      leaseToken: [...callerLeases][0] ?? null,
      workerId,
      signal,
      event: {
        kind: 'broker.quiesce.race_exclusive_grants',
        targetClass: origin => classifyTargetClass(origin, targetClassOptions),
        reason: `${burst} burst holds the origin exclusively`,
        storage: grant.storage,
      },
    })
    const leases = new Map(hold.entered.map(entry => [entry.origin, entry.leaseToken]))
    try {
      return await run(origin => {
        const leaseToken = leases.get(origin)
        if (leaseToken === undefined)
          throw new BrokerDenied(`No quiesce hold for burst origin ${origin}.`)
        return leaseToken
      })
    } finally {
      hold.release()
    }
  }
}
