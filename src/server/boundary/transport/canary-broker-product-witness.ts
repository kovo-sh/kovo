/**
 * C94 M5 / E7: mount-free out-of-band product witness. A `blind_exec_sentinel` round's host-drawn operand pairs
 * (`prove-blind-exec-mints.ts`) yield two 192-bit products the target can only know by evaluating the expression; the
 * mint registers both for its run (`registerEvaluatedProduct`, disposed at round close) and every token callback the
 * broker records — HTTP(S) or DNS — is built here (`captureEvaluatedProductHit`), stamping the registered same-run
 * products found digit-bounded in the PRE-redaction callback planes as `evaluatedProducts` (plane + sha256 only).
 *
 * Matching is exact host custody, not extraction: only products the host itself registered for the token's run can
 * match, by their canonical decimal bytes, and only when no other decimal digit abuts them (a longer number that merely
 * contains the product never attests it). Compressed callback bodies are scanned as raw wire only (no witness).
 */
import type { IncomingHttpHeaders } from 'node:http'
import { extractArtifact } from './canary-broker-callback.ts'
import {
  captureCallbackEvidence,
  captureDnsQueryEvidence,
  type CallbackBodyCapture,
} from './canary-broker-egress-capture.ts'
import type { RawDnsQname } from './canary-broker-dns.ts'
import { sha256Hex, type CanaryResponsePlan } from './canary-broker-internal-sentinel.ts'
import type {
  CanaryCallbackPlane,
  CanaryEvaluatedProduct,
  CanaryHit,
  CanaryPeerAttestation,
} from './canary-broker-types.ts'

// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — products of two operands in `[2^96, 2^97)` lie in `[2^192, 2^194)`.
const PRODUCT_LOW = 2n ** 192n
// kovo-cap: physical:BLIND_EXEC_OPERAND_WINDOW — exclusive upper bound of the 192-bit product window.
const PRODUCT_HIGH = 2n ** 194n
// kovo-cap: physical:CANARY_DNS_QNAME_CHARS — stored DNS display fields (RFC 1035 names are at most 255 octets).
const DNS_PATH_CHARS = 512
// kovo-cap: physical:CANARY_DNS_QNAME_CHARS — stored DNS host display field.
const DNS_HOST_CHARS = 256
// kovo-cap: physical:CANARY_REMOTE_IP_CHARS — stored peer address display field.
const REMOTE_IP_CHARS = 128

/** One live product registration; its owner (the prove round that minted the challenge) disposes it at close. */
interface ProductRegistration {
  readonly runId: string
  readonly product: string
}

/** Live owner-disposed registrations (every entry leaves with its round's disposer). */
const PRODUCT_REGISTRATIONS = new Set<ProductRegistration>()

/** Register a host-drawn 192-bit product for its run's callbacks; returns the idempotent disposer. Out of window throws. */
export function registerEvaluatedProduct(runId: string, product: bigint): () => void {
  if (product < PRODUCT_LOW || product >= PRODUCT_HIGH)
    throw new RangeError('evaluated product outside the 192-bit operand-product window')
  const registration = Object.freeze({ runId, product: product.toString() })
  PRODUCT_REGISTRATIONS.add(registration)
  return () => {
    PRODUCT_REGISTRATIONS.delete(registration)
  }
}

const isDigit = (code: number): boolean => code >= 48 && code <= 57

/** True when `text` holds the product's canonical decimal bytes with no abutting decimal digit. */
function carriesProduct(text: string, product: string): boolean {
  for (let i = text.indexOf(product); i >= 0; i = text.indexOf(product, i + 1)) {
    if (!isDigit(text.charCodeAt(i - 1)) && !isDigit(text.charCodeAt(i + product.length)))
      return true
  }
  return false
}

/** Same-run registered products found in the callback planes (deduplicated per product + plane). */
function evaluatedProductsOf(
  runId: string | null,
  planes: readonly (readonly [CanaryCallbackPlane, string])[],
): CanaryEvaluatedProduct[] {
  if (runId === null) return []
  const found = new Map<string, CanaryEvaluatedProduct>()
  for (const { runId: owner, product } of PRODUCT_REGISTRATIONS) {
    if (owner !== runId) continue
    for (const [plane, text] of planes) {
      const key = `${product}\u0000${plane}`
      if (!found.has(key) && carriesProduct(text, product))
        found.set(key, { plane, productSha256: sha256Hex(product) })
    }
  }
  return [...found.values()]
}

/** One token callback as a listener received it (pre-redaction). */
export type ProductHitSource =
  | {
      readonly kind: 'dns'
      readonly token: string
      readonly rawQname: RawDnsQname
      readonly queryType: string
      readonly remoteIp: string
      /** The listener's peer verdict: attested only by the lab DNS sinkhole. */
      readonly peer: CanaryPeerAttestation
      readonly plans: Iterable<readonly [string, CanaryResponsePlan]>
      readonly receivedAtMs: number
    }
  | {
      readonly kind: 'http'
      readonly protocol: 'http' | 'https'
      readonly token: string
      readonly method: string
      readonly remoteIp: string
      readonly url: URL
      readonly headers: IncomingHttpHeaders
      readonly body: CallbackBodyCapture
      /** Every live response plan (all redacted from stored fields; only the run's attest echoes). */
      readonly plans: Iterable<readonly [string, CanaryResponsePlan]>
      readonly receivedAtMs: number
    }

/**
 * Build the recorded hit for one token callback (`runId` = the token's run, `null` = unknown token: no echo or product
 * attests), stamping `evaluatedProducts` when the PRE-redaction planes carry a same-run registered product.
 */
export function captureEvaluatedProductHit(src: ProductHitSource, runId: string | null): CanaryHit {
  const receivedAt = new Date(src.receivedAtMs).toISOString()
  if (src.kind === 'dns') {
    const products = evaluatedProductsOf(runId, [['dns_qname', src.rawQname]])
    const { rawQname, peer, plans } = src
    const { displayQname, ...evidence } = captureDnsQueryEvidence({ rawQname, plans, runId })
    return {
      protocol: 'dns',
      token: src.token,
      method: 'DNS',
      path: displayQname.slice(0, DNS_PATH_CHARS),
      query: src.queryType,
      queryType: src.queryType,
      dnsHost: displayQname.slice(0, DNS_HOST_CHARS),
      remoteIp: src.remoteIp.slice(0, REMOTE_IP_CHARS),
      userAgent: '',
      headers: {},
      ...evidence,
      peerAttestation: peer,
      ...(products.length > 0 ? { evaluatedProducts: products } : {}),
      receivedAt,
      timestamp: src.receivedAtMs,
    }
  }
  const headerValues = Object.values(src.headers).flatMap(v =>
    v === undefined ? [] : [Array.isArray(v) ? v.join(', ') : v],
  )
  const products = evaluatedProductsOf(runId, [
    ['path', src.url.pathname],
    ['query', src.url.search],
    ...headerValues.map(v => ['header', v] as const),
    ['body', src.body.retainedWire.toString('utf8')],
  ])
  const artifact = extractArtifact(src.url, src.headers['x-kovo-artifact'])
  const evidence = captureCallbackEvidence({
    ...{ url: src.url, headers: src.headers, body: src.body },
    ...{ plans: src.plans, runId },
  })
  return {
    ...{ protocol: src.protocol, token: src.token, method: src.method, remoteIp: src.remoteIp },
    ...evidence,
    ...(artifact ? { artifact } : {}),
    ...(products.length > 0 ? { evaluatedProducts: products } : {}),
    receivedAt,
    timestamp: src.receivedAtMs,
  }
}
