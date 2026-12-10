/**
 * Request-broker batch / race-burst execution and recon inspection (public root, DNS, TLS) layer.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { resolve4, resolve6, resolveCname, resolveNs, resolveTxt } from 'node:dns/promises'
import { connect as tlsConnect } from 'node:tls'
import { defaultMaxRpsPerOrigin } from '../../../domain.ts'
import ipaddr from 'ipaddr.js'
import { EgressGateway, isMetadataOrLinkLocalAddress } from '../egress/gateway.ts'
import type { NamedSecret } from '../../redact.ts'
import { classifyTargetClass } from '../../target-load-policy.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { quiesceWorkerId } from './broker-origin-quiesce.ts'
import { extractTlsMetadata, RaceBarrier } from './transport.ts'
import { withAbort } from './wire-helpers.ts'
import { resolveGrantMaxRps } from './broker-admission-helpers.ts'
import { BrokerHttpBase } from './broker-http.ts'
import { observed, preferredPinnedAddress } from './broker-helpers.ts'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type PublicAddress,
  type PublicObservation,
  type RawHttpResponse,
  routeTemplateForPath,
  type TlsMetadata,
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

export interface DnsInspectionResult {
  origin: string
  hostname: string
  a: string[]
  aaaa: string[]
  cname: string[]
  txt: string[]
  ns: string[]
  nxdomain: boolean
  danglingNoIp: boolean
  durationMs: number
}

export interface TlsInspectionResult {
  origin: string
  hostname: string
  resolvedIp: string
  port: number
  tls: TlsMetadata
  durationMs: number
}

export type DnsRecordResolver = (
  hostname: string,
  signal: AbortSignal,
) => Promise<{
  a: string[]
  aaaa: string[]
  cname: string[]
  txt: string[]
  ns: string[]
  nxdomain: boolean
}>

export type TlsInspector = (
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
) => Promise<TlsMetadata>

async function defaultDnsRecordResolver(hostname: string, signal: AbortSignal) {
  const safe = async <T>(
    fn: () => Promise<T>,
    fallback: T,
  ): Promise<{ value: T; nxdomain: boolean }> => {
    try {
      const value = await withAbort(fn(), signal)
      return { value, nxdomain: false }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code
      return { value: fallback, nxdomain: code === 'ENOTFOUND' || code === 'NXDOMAIN' }
    }
  }
  const [aRes, aaaaRes, cnameRes, txtRes, nsRes] = await Promise.all([
    safe(() => resolve4(hostname), [] as string[]),
    safe(() => resolve6(hostname), [] as string[]),
    safe(() => resolveCname(hostname), [] as string[]),
    safe(() => resolveTxt(hostname), [] as string[][]),
    safe(() => resolveNs(hostname), [] as string[]),
  ])
  // kovo-cap: render:TXT record window of the DnsInspectionResult report (not a frontier)
  const txt = txtRes.value.map(chunks => chunks.join('')).slice(0, 64)
  const hasAny =
    aRes.value.length > 0 ||
    aaaaRes.value.length > 0 ||
    cnameRes.value.length > 0 ||
    txt.length > 0 ||
    nsRes.value.length > 0
  const nxdomain = !hasAny && (aRes.nxdomain || cnameRes.nxdomain)
  return {
    // kovo-cap: render:DNS record window of the DnsInspectionResult report (not a frontier)
    a: aRes.value.slice(0, 32),
    // kovo-cap: render:DNS record window of the DnsInspectionResult report (not a frontier)
    aaaa: aaaaRes.value.slice(0, 32),
    // kovo-cap: render:DNS record window of the DnsInspectionResult report (not a frontier)
    cname: cnameRes.value.slice(0, 32),
    txt,
    // kovo-cap: render:DNS record window of the DnsInspectionResult report (not a frontier)
    ns: nsRes.value.slice(0, 32),
    nxdomain,
  }
}

function defaultTlsInspector(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
): Promise<TlsMetadata> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(signal.reason)
      return
    }
    const port = url.port ? Number(url.port) : 443
    // rejectUnauthorized: false ONLY for read-only TLS certificate inspection (zero HTTP bytes sent)
    // so expired, self-signed, or SAN-mismatched certificates can be inspected and reported honestly.
    const socket = tlsConnect({
      host: address.address,
      port,
      servername: url.hostname,
      rejectUnauthorized: false,
    })
    let settled = false
    const finish = (err?: unknown, metadata?: TlsMetadata) => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      socket.destroy()
      if (err) reject(err)
      else resolve(metadata!)
    }
    const onAbort = () => finish(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('secureConnect', () => {
      try {
        const meta = extractTlsMetadata(socket, url.hostname)
        finish(undefined, meta)
      } catch (err) {
        finish(err)
      }
    })
    socket.once('error', err => finish(err))
  })
}

/** Batch, race-burst, and recon-inspection layer of `RequestBroker`. */
export abstract class BrokerRaceBase extends BrokerHttpBase {
  // Implemented by a later layer (ultimately `RequestBroker` in ./broker.ts); signatures are derived from it.
  protected abstract acquireSlot(
    ...args: Parameters<RequestBroker['acquireSlot']>
  ): ReturnType<RequestBroker['acquireSlot']>
  protected abstract executePreparedHttp(
    ...args: Parameters<RequestBroker['executePreparedHttp']>
  ): ReturnType<RequestBroker['executePreparedHttp']>
  protected abstract isOfflineMode(
    ...args: Parameters<RequestBroker['isOfflineMode']>
  ): ReturnType<RequestBroker['isOfflineMode']>

  async readPublicRoot(grant: Grant, signal: AbortSignal): Promise<PublicObservation> {
    if (!grant.origin) throw new BrokerDenied('Grant origin is required for readPublicRoot.')
    if (this.isOfflineMode() && !EgressGateway.isLoopbackLiteral(new URL(grant.origin).hostname)) {
      throw new BrokerDenied(
        'Public root discovery is disabled in offline mode for non-loopback origins.',
      )
    }
    const initial = this.admissionEngine.admit(
      {
        kind: 'public_root',
        origin: grant.origin,
        method: 'GET',
        pathAndQuery: '/',
        allowQuery: false,
      },
      grant,
    )
    this.enforceAdmission(initial, { pathAndQuery: '/' }, grant)

    const localLab = Boolean(initial.localLab)
    const targetClassOverride = this.resolveTargetClassOverride(grant)
    const scopeRunKey = this.resolveScopeRunKey(undefined, grant)
    const telemetryRunId = scopeRunKey === 'default' ? null : scopeRunKey
    let deadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)])
    const transport = this.httpTransport
    let url = new URL('/', grant.origin)
    const deny: (message: string) => never = (message: string): never => {
      this.auditDenied(grant, url.origin, {
        reason: message,
        method: 'GET',
        path: `${url.pathname}${url.search}`,
      })
      throw new BrokerDenied(message)
    }
    let redirect = 0
    const check = () => {
      deadline.throwIfAborted()
      const hop = this.admissionEngine.admitScopeHop(url, grant, {
        allowQuery: false,
        requireTargetRole: true,
      })
      if (!hop.allowed) deny(hop.reason)
    }
    for (redirect = 0; redirect <= 3; redirect += 1) {
      check()
      const addresses = await this.resolveAndCheckAddresses(
        url.hostname,
        grant,
        deadline,
        url.origin,
        {
          method: 'GET',
          path: `${url.pathname}${url.search}`,
        },
        localLab,
      )
      check()
      const chosenAddress = preferredPinnedAddress(addresses)
      const hopTargetClass = classifyTargetClass(url.origin, {
        allowLocalLab: localLab,
        ...(targetClassOverride !== undefined ? { targetClassOverride } : {}),
      })
      const release = await this.admitWithinBudget(url.origin, signal, deadline, () =>
        this.acquireSlot(
          url.origin,
          () => resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin),
          deadline,
          false,
          routeTemplateForPath(url.pathname),
          localLab,
          scopeRunKey,
          {
            resolvedIp: chosenAddress.address,
            targetClassOverride,
            storage: grant.storage,
            admissionBudgetMs: 15_000,
          },
        ),
      )
      deadline = AbortSignal.any([signal, AbortSignal.timeout(15_000)]) // wire clock starts after admission
      let response: RawHttpResponse
      try {
        const ks = this.getKillSwitch()
        ks.assertAllowed(grant.tenantId ?? null)
        deadline.throwIfAborted()
        grant.audit('allowed', url.origin)
        response = await withAbort(
          transport(url, chosenAddress, deadline, {
            readBody: false,
            rejectUnauthorized: this.options.rejectUnauthorized ?? true,
            tenantId: grant.tenantId ?? null,
            killSwitch: ks,
          }),
          deadline,
        )
      } finally {
        release()
      }
      check()
      grant.audit('observed', url.origin, response.status)
      this.recordStatus(url.origin, response.status, grant.audit, {
        routeTemplate: routeTemplateForPath(url.pathname),
        headers: response.headers,
        configuredRps: resolveGrantMaxRps(grant, defaultMaxRpsPerOrigin),
        runId: telemetryRunId,
        targetClass: hopTargetClass,
        storage: grant.storage,
      })
      if (![301, 302, 303, 307, 308].includes(response.status)) {
        return observed(grant.origin, url, response, this.options.source ?? 'public response')
      }
      const location = response.headers.location
      if (!location || redirect === 3)
        return deny('The public response could not be followed within the redirect limit.')
      try {
        url = new URL(location, url)
      } catch {
        deny('The redirect destination is invalid.')
      }
    }
    return deny('The public response exceeded the redirect limit.')
  }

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

  async inspectDns(
    origin: string,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<DnsInspectionResult> {
    const decision = this.admissionEngine.admit(
      { kind: 'dns', origin, method: 'DNS', pathAndQuery: '/' },
      grant,
    )
    this.enforceAdmission(decision, { pathAndQuery: '/' }, grant)
    const parsed = decision.parsedUrl
    const offline = this.isOfflineMode()
    const hostname = parsed.hostname.replace(/^\[|\]$/g, '')
    const literal = ipaddr.isValid(hostname) ? ipaddr.process(hostname) : null
    if (offline && literal && isMetadataOrLinkLocalAddress(literal.toString())) {
      throw new BrokerDenied('Metadata and link-local DNS inspection are disabled in offline mode.')
    }
    if (offline && !literal) {
      this.auditDenied(grant, parsed.origin, {
        reason: 'External DNS inspection is disabled in offline mode.',
        method: 'DNS',
        path: '/',
      })
      throw new BrokerDenied('External DNS inspection is disabled in offline mode.')
    }

    const started = Date.now()
    const records = await this.withKillSwitch(signal, grant, async (ksSignal, ks) => {
      const deadline = AbortSignal.any([ksSignal, AbortSignal.timeout(15_000)])
      ks.assertAllowed(grant.tenantId ?? null)
      grant.audit('allowed', parsed.origin)
      const dnsResolver = this.options.dnsResolver ?? defaultDnsRecordResolver
      const resolved = await dnsResolver(parsed.hostname, deadline)
      ks.assertAllowed(grant.tenantId ?? null)
      deadline.throwIfAborted()
      return resolved
    })

    const danglingNoIp =
      records.cname.length > 0 && records.a.length === 0 && records.aaaa.length === 0
    grant.audit('observed', parsed.origin)

    return {
      origin: parsed.origin,
      hostname: parsed.hostname,
      a: records.a,
      aaaa: records.aaaa,
      cname: records.cname,
      txt: records.txt,
      ns: records.ns,
      nxdomain: records.nxdomain,
      danglingNoIp,
      durationMs: Date.now() - started,
    }
  }

  async inspectTls(
    origin: string,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<TlsInspectionResult> {
    const decision = this.admissionEngine.admit(
      { kind: 'tls', origin, method: 'TLS', pathAndQuery: '/' },
      grant,
    )
    this.enforceAdmission(decision, { pathAndQuery: '/' }, grant)
    const parsed = decision.parsedUrl

    const started = Date.now()
    const { chosen, tls } = await this.withKillSwitch(signal, grant, async (ksSignal, ks) => {
      const deadline = AbortSignal.any([ksSignal, AbortSignal.timeout(15_000)])
      const addresses = await this.resolveAndCheckAddresses(
        parsed.hostname,
        grant,
        deadline,
        parsed.origin,
        {
          method: 'TLS',
          path: '/',
        },
      )
      const picked = preferredPinnedAddress(addresses)
      const inspector = this.options.tlsInspector ?? defaultTlsInspector

      ks.assertAllowed(grant.tenantId ?? null)
      grant.audit('allowed', parsed.origin)
      const inspected = await inspector(parsed, picked, deadline)
      ks.assertAllowed(grant.tenantId ?? null)
      return { chosen: picked, tls: inspected }
    })
    grant.audit('observed', parsed.origin)

    return {
      origin: parsed.origin,
      hostname: parsed.hostname,
      resolvedIp: chosen.address,
      port: parsed.port ? Number(parsed.port) : 443,
      tls,
      durationMs: Date.now() - started,
    }
  }
}
