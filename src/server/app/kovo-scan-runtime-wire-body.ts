/**
 * Hosted `KovoScanRuntime` HTTP wire shaping (`layer: app`): structured in-memory request bodies (`multipartParts` /
 * `bodyBase64`) become the exact wire bytes, and round-isolated `session` keys select their own cookie / CSRF jars.
 *
 * Same contract as the live broker staging: at most one body shape (conflicts fail closed before any egress), the
 * multipart boundary and `content-type` are host-owned, binary payloads reach the wire byte-identical, and the recorded
 * request body is a secret-free transcript (text values verbatim, binary payloads as a content digest only).
 */
import type { RuntimeHttpRequest } from '../core/ports/kovo-scan-runtime.ts'
import { buildMultipartBody, canonicalBodyBase64 } from '../verify/coding-prove/prove-http-body.ts'
import { proveWireBodyTranscript } from '../verify/coding-prove/prove-wire-body.ts'

export interface HostedWireBody {
  /** Exact wire bytes / text (`undefined` => no body). */
  readonly wire: string | Buffer | undefined
  /** Recorded (fact-log / vault) request body text. */
  readonly recorded: string | undefined
  /** Host-owned `content-type` (multipart boundary, binary default); `null` => keep the caller's headers as-is. */
  readonly contentType: string | null
  /** True when the host content type replaces any caller `content-type` (multipart boundary). */
  readonly forceContentType: boolean
}

/** The wire body of one hosted request; conflicting body shapes fail closed before any egress. */
export function hostedWireBodyOf(req: RuntimeHttpRequest): HostedWireBody {
  const parts = req.multipartParts !== undefined
  const shapes = [req.body !== undefined, parts, req.bodyBase64 !== undefined]
  if (shapes.filter(Boolean).length > 1) {
    throw new TypeError(
      'Request body shapes body, multipartParts and bodyBase64 are mutually exclusive.',
    )
  }
  if (parts) {
    const built = buildMultipartBody(req.multipartParts)
    const recorded = proveWireBodyTranscript({ multipartParts: req.multipartParts! })
    return { wire: built.bytes, recorded, contentType: built.contentType, forceContentType: true }
  }
  if (req.bodyBase64 !== undefined) {
    const canonical = canonicalBodyBase64(req.bodyBase64)
    return {
      wire: Buffer.from(canonical, 'base64'),
      recorded: proveWireBodyTranscript({ bodyBase64: canonical }),
      contentType: 'application/octet-stream',
      forceContentType: false,
    }
  }
  return { wire: req.body, recorded: req.body, contentType: null, forceContentType: false }
}

/** Caller headers with the host-owned `content-type` applied (replaced when forced, else only when absent). */
export function withHostedContentType(
  headers: Readonly<Record<string, string>> | undefined,
  body: HostedWireBody,
): Record<string, string> {
  const out: Record<string, string> = { ...headers }
  if (body.contentType === null) return out
  const keys = Object.keys(out).filter(k => k.toLowerCase() === 'content-type')
  if (keys.length > 0 && !body.forceContentType) return out
  for (const k of keys) delete out[k]
  out['content-type'] = body.contentType
  return out
}

const SESSION_SEP = '\u0000'

/** Jar key of a persona send: the persona's run jar, or its round-isolated `session` jar. */
export function hostedJarKey(persona: string, session: string | undefined): string {
  return session === undefined ? persona : `${persona}${SESSION_SEP}${session}`
}

/** Drop every persona's jar of a finished round `session` (deterministic round-end disposal). */
export function releaseHostedSessionJars(
  jars: readonly Map<string, unknown>[],
  session: string,
): void {
  const suffix = `${SESSION_SEP}${session}`
  for (const m of jars) for (const key of [...m.keys()]) if (key.endsWith(suffix)) m.delete(key)
}
