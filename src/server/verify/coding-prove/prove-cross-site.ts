/**
 * `kovo.crossSite({ victim, method, url, form?, read })` (`layer: verify`): the host-brokered cross-site forgery
 * primitive. The host (never the script) opens a real Chromium page on a host-owned cross-site origin and sends ONE
 * HTML form `POST` (url-encoded `form` fields) or top-level `GET` navigation to `url`, first from a context holding no
 * credential (the twin), then from a context seeded with ONLY the victim's own issued cookies; each arm is bracketed by
 * the victim's own brokered `GET read` (the round's `kovo.http`, so the readbacks are round exchanges). Chromium's own
 * SameSite / cookie policy decides what rides; the recording settles through `browser_csrf`
 * (`prove-cross-site-settlement.ts`) and the kernel's verdict is returned for the script to read.
 *
 * Custody: mint handles in `url` / `form` are substituted host-side; a value still carrying a host redaction
 * placeholder (a broker-attested anti-forgery token or another run secret) fails closed: an attacker page never holds
 * the victim's secrets, so a forgery that forwards one proves nothing.
 */
import type { CrossSiteCsrfRecord } from '../../boundary/browser/cross-site-csrf.ts'
import {
  countPrimitiveCall,
  primitiveOptions,
  type ChoreographyDeps,
} from './prove-exchange-scope.ts'
import type { ProveCrossSitePort } from './prove-host-core.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { judgeCrossSiteCsrf, type CrossSiteRoundRecord } from './prove-cross-site-settlement.ts'

const USAGE =
  "const r = await kovo.crossSite({ victim: owner, method: 'POST', url: '/settings/email', " +
  "form: { email: 'x@kovo-mint.invalid' }, read: '/api/me' })"
const KEYS = ['victim', 'method', 'url', 'form', 'read'] as const
/** Marker of a host redaction placeholder (`[redacted:<label>]`) in a script-visible value. */
const REDACTED_MARKER = '[redacted:'

export interface KovoCrossSiteDeps extends Pick<ChoreographyDeps, 'gate' | 'onCounter'> {
  /** The round's own `kovo.http` (normalizer + `dispatchExchange` + framer): the victim's readbacks are round exchanges. */
  readonly http: (...args: unknown[]) => Promise<unknown>
  readonly port: ProveCrossSitePort
  /** Substitute the round's mint handles with their plaintext (the value the browser sends). */
  readonly resolveHandles: (text: string) => string
  readonly targetOrigin: string
  readonly signal: AbortSignal
  /** Keep the recording for the round's `browser_csrf` settlement. */
  readonly record: (entry: CrossSiteRoundRecord) => void
}

const misuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.crossSite: ${problem}`, USAGE)

/** A persona id: a `kovo.users` entry (its `id`) or a persona id string. */
function personaOf(v: unknown): string {
  const id =
    typeof v === 'string' ? v : typeof v === 'object' && v !== null ? Reflect.get(v, 'id') : null
  if (typeof id !== 'string' || id.length === 0)
    throw misuse('victim must be a kovo.users entry or persona id')
  return id
}

/** Url-encoded form fields in order (`Record` or `URLSearchParams`); scalars only. */
function formOf(v: unknown): [string, string][] {
  if (v === undefined) return []
  if (v instanceof URLSearchParams) return [...v.entries()]
  if (typeof v !== 'object' || v === null || Array.isArray(v))
    throw misuse('form must be a record of scalars or URLSearchParams')
  return Object.entries(v).map(([k, value]) => {
    if (!['string', 'number', 'boolean'].includes(typeof value))
      throw misuse(`form.${k} must be a string, number or boolean`)
    return [k, String(value)]
  })
}

/** The forged request's options, validated and with mint handles substituted. */
function forgeryOf(raw: unknown, deps: KovoCrossSiteDeps) {
  const opts = primitiveOptions(raw, 'crossSite', KEYS, USAGE)
  const method = typeof opts.method === 'string' ? opts.method.toUpperCase() : ''
  if (method !== 'GET' && method !== 'POST')
    throw misuse("method must be 'GET' (top-level navigation) or 'POST' (form submission)")
  if (typeof opts.url !== 'string' || typeof opts.read !== 'string')
    throw misuse('url and read must be strings (a path or an absolute URL)')
  const form = formOf(opts.form).map(([k, v]) => [k, deps.resolveHandles(v)] as [string, string])
  if (method === 'GET' && form.length > 0)
    throw misuse('a GET forgery carries its fields in url (a top-level navigation has no body)')
  const url = new URL(deps.resolveHandles(opts.url), deps.targetOrigin).href
  const carried = [url, ...form.flat()]
  if (carried.some(v => v.includes(REDACTED_MARKER)))
    throw misuse(
      'the forgery carries a host-redacted secret: an attacker page never holds the victim token',
    )
  return { persona: personaOf(opts.victim), method, url, form, read: opts.read } as const
}

/** The response view fields a readback needs (`kovo.http` frames them). */
function readbackView(view: unknown): { body: string; lossless: boolean; exchangeId: string } {
  const field = (k: string) =>
    typeof view === 'object' && view !== null ? Reflect.get(view, k) : undefined
  const body = field('body')
  const exchangeId = field('exchangeId')
  if (typeof body !== 'string' || typeof exchangeId !== 'string')
    throw new Error('kovo.crossSite: readback response view is malformed')
  return { body, lossless: field('bodyTruncated') !== true, exchangeId }
}

/** `kovo.crossSite(opts)`: see the module doc. */
export function kovoCrossSiteApi(deps: KovoCrossSiteDeps): (raw: unknown) => Promise<unknown> {
  return raw => {
    const forgery = forgeryOf(raw, deps)
    countPrimitiveCall(deps, 'crossSite')
    return deps.gate(async () => {
      if (deps.port.kind === 'unavailable')
        throw new Error(`cross_site_unavailable: ${deps.port.reason}`)
      const readbackIds: string[] = []
      const readback = async () => {
        const view = readbackView(await deps.http(forgery.persona, forgery.read, { method: 'GET' }))
        readbackIds.push(view.exchangeId)
        return { lossless: view.lossless, body: view.body }
      }
      const outcome = await deps.port.forge(
        {
          persona: forgery.persona,
          method: forgery.method,
          url: forgery.url,
          form: forgery.form,
          signal: deps.signal,
        },
        readback,
      )
      if (outcome.kind === 'unavailable')
        throw new Error(`cross_site_unavailable: ${outcome.reason}`)
      const record: CrossSiteCsrfRecord = outcome.record
      deps.record({ record, readbackExchangeIds: readbackIds })
      const judged = judgeCrossSiteCsrf(record)
      return Object.freeze({
        confirmed: judged.confirmed,
        reasonCode: judged.reasonCode,
        reason: judged.reason,
        status: record.victim.crossSiteRequest.status,
        twinStatus: record.twin.crossSiteRequest.status,
      })
    })
  }
}
