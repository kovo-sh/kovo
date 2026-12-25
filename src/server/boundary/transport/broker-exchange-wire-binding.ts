/**
 * Request-broker wire-binding layer: the DNS-pin stage (rebind guard) and the one CSRF carrier binder of an HTTP hop.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import { isGrantedLoopbackOrigin, isOriginInGrantScope } from './request-admission-scope.ts'
import { egressDenied } from './broker-lifecycle-custody.ts'
import type { BrokerHttpRequest, PublicAddress } from './broker-types.ts'
import { isLoopbackLiteral } from '../../core/ports/floor-and-load.ts'
import type { NamedSecret } from '../../redact.ts'
import { BrokerExchangeStagesBase, type ExchangeHopState } from './broker-exchange-stages.ts'
import { learnBrowserEchoedCsrf } from './broker-exchange-cookie-stage.ts'
import { bindCsrfCarrier, type CsrfCarrierBinding, type CsrfCarrierHop } from './broker-jar-csrf.ts'
import type { Grant, RequestBroker } from './broker.ts'

/**
 * The broker defaults `Content-Type: application/json` only for a caller body that IS a JSON object/array document;
 * a raw non-JSON body sent without a caller content type goes out without one (never an invented media type).
 */
export function isJsonDocumentBody(body: string | Buffer | undefined): body is string {
  if (typeof body !== 'string') return false
  const trimmed = body.trim()
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return false
  try {
    JSON.parse(trimmed)
    return true
  } catch {
    return false
  }
}

/** Wire-binding layer of `RequestBroker`. */
export abstract class BrokerWireBindingBase extends BrokerExchangeStagesBase {
  /**
   * The dns-pin stage. Local-lab keeps its loopback/private admission; otherwise only the hop's exact granted
   * loopback origin (scheme + host + port on a loopback LITERAL) widens the pin, and then EVERY pinned address must be
   * loopback: a resolver answering a private/public address for a loopback literal fails closed.
   */
  protected async pinExchangeAddresses(
    s: Pick<ExchangeHopState, 'localLab' | 'url' | 'deadline'>,
    grant: Grant,
    auditContext: {
      method: string
      path: string
      persona?: string
      secrets?: readonly NamedSecret[]
    },
  ): Promise<PublicAddress[]> {
    const grantedLoopback =
      !s.localLab && isGrantedLoopbackOrigin(s.url.origin, o => isOriginInGrantScope(grant, o))
    const addresses = await this.resolveAndCheckAddresses(
      s.url.hostname,
      grant,
      s.deadline,
      s.url.origin,
      auditContext,
      s.localLab || grantedLoopback,
    )
    if (grantedLoopback && !addresses.every(a => isLoopbackLiteral(a.address))) {
      const reason = 'The target hostname did not resolve exclusively to public addresses.'
      this.auditDenied(
        grant,
        s.url.origin,
        { reasonCode: 'host_denied', reason, method: auditContext.method, path: auditContext.path },
        auditContext.secrets,
      )
      throw egressDenied('host_denied', reason)
    }
    return addresses
  }

  /**
   * The ONE CSRF carrier binding every HTTP hop runs: the shared
   * `bindCsrfCarrier` writes the header / form-field / multipart / JSON carriers onto `s.outboundHeaders` and attests
   * every presented token in the run secret registry before the hop reaches the wire.
   */
  protected bindExchangeCsrf(
    s: ExchangeHopState,
    req: BrokerHttpRequest,
    grant: Grant,
    hop: Pick<
      CsrfCarrierHop,
      'method' | 'crossOrigin' | 'body' | 'callerHeaders' | 'outgoingCookies' | 'vaultHeaderNames'
    >,
  ): CsrfCarrierBinding {
    const { jar } = s
    const storage = this.options.storage ?? grant.storage
    // C99 M5: only the page's own fetch/XHR teaches the jar which cookie the app echoes as its CSRF header.
    if (jar && req.browserInitiator) {
      const opts = { storage, wasMutating: false, retiredSecrets: [], transientSecrets: [] }
      const echo = { jar, url: s.url, method: hop.method, initiator: req.browserInitiator }
      const learnHop = { ...echo, crossOrigin: hop.crossOrigin, callerHeaders: hop.callerHeaders }
      learnBrowserEchoedCsrf(this.jarCaptureHost(), learnHop, opts)
    }
    const bound = bindCsrfCarrier(
      {
        ...hop,
        ...{ jar, url: s.url, bind: req.csrfBind, outboundHeaders: s.outboundHeaders },
        ...{ vaultCookies: s.vaultCookies, multipartParts: req.multipartParts },
      },
      {
        decodeToken: raw => this.decodeCsrfToken(raw),
        registerSecret: (label, value) => {
          if (jar) this.registerSecret(jar.runId, label, value, storage)
        },
      },
    )
    if (jar) this.emitBodySpliced(jar.runId, s.url.origin, hop.method, bound, storage)
    return bound
  }

  /** `broker.csrf.body_spliced`: the binder put a carrier into this hop's body (never alters the exchange). */
  private emitBodySpliced(
    runId: string,
    origin: string,
    method: string,
    { body, carriers }: CsrfCarrierBinding,
    storage: Grant['storage'],
  ): void {
    const bodyCarriers = carriers.filter(c => c !== 'header')
    if (bodyCarriers.length === 0) return
    try {
      storage?.event(
        runId === 'default' ? null : runId,
        'broker.csrf.body_spliced',
        'Anti-forgery carrier spliced into the request body.',
        { origin, method, carriers: bodyCarriers, bodyBytes: Buffer.byteLength(body ?? '') },
      )
    } catch {
      /* telemetry is best-effort and must never alter the exchange (e.g. a run with no durable row) */
    }
  }

  protected abstract applyLabTraceIdHeader(
    ...args: Parameters<RequestBroker['applyLabTraceIdHeader']>
  ): ReturnType<RequestBroker['applyLabTraceIdHeader']>
}
