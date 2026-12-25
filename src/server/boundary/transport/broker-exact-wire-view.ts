/**
 * The exact-value agent wire view of one brokered response: the broker's pre-heuristic raw capture (`onRawResponse`)
 * with ONLY Kovo's own broker-injected persona secrets scrubbed (the run's static secrets, the grant's current persona
 * credentials, and any vault cookie the target rotated on this very response). Target-returned CSRF tokens, JWTs, reset
 * tokens, signed URLs and cookies stay readable, so the view keeps the wire's own bytes beside the wire
 * `Content-Length`: a heuristic / jar-custody placeholder is longer than the value it replaces, and a redacted body
 * would seal as a cut capture. Persisted surfaces (store, transcripts, UI, receipts) keep their full heuristic
 * `redact()`. Shared by every prove seam that hands a script a brokered response (the live seam and the retest tail) and
 * by the live page hops a proof round commits to its ledger.
 */
import { cookieHeaderPairs, createSecretNeedleBuilder } from '../custody/vault-secret-needles.ts'
import { redactExactValues, type NamedSecret } from '../../redact.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import type { Grant } from './broker.ts'
import { isRoundEphemeralJarSessionKey } from './broker-jar-csrf-preflight.ts'
import type { BrokerExchangeResult, BrokerHttpRequest } from './broker-types.ts'

/** The broker's host-only, in-process pre-redaction capture of one exchange (`BrokerHttpRequest.onRawResponse`). */
export type BrokerRawCapture = Parameters<NonNullable<BrokerHttpRequest['onRawResponse']>>[0]

/**
 * DJ-AFL S3b scoped raw `Cookie` custody: the hop's pre-scrub outbound `Cookie` (`null`: none sent) for the host's
 * `rawCookieCustody` hop, else `undefined` (never captured). Zero vault exposure: no persona header plane, no vault
 * cookie, and the hop rides a host round-ephemeral jar or a frozen fork of one (only round-minted cookies).
 */
export function rawRequestCookieCustodyOf(input: {
  readonly req: Pick<BrokerHttpRequest, 'rawCookieCustody' | 'session' | 'frozenForkFromJarId'>
  readonly includePersona: boolean
  readonly vaultCookieNames: readonly string[]
  readonly outboundHeaders: HeaderBag
}): string | null | undefined {
  const { req } = input
  const frozenFork =
    sessionScopeOf(req.session)?.kind === 'frozen_jar' &&
    isRoundEphemeralJarSessionKey(req.frozenForkFromJarId)
  const roundJar = isRoundEphemeralJarSessionKey(req.session) || frozenFork
  if (req.rawCookieCustody !== true || input.includePersona || !roundJar) return undefined
  if (input.vaultCookieNames.length > 0) return undefined
  return headerCI(input.outboundHeaders, 'cookie') || null
}

/**
 * Exact needles of one agent view: the run's static secrets, the grant's current persona credentials, and any persona
 * credential the target rotated on this very response — a raw `Set-Cookie` re-setting a cookie the Persona Vault
 * injected on the request (attested `vaultCookieNames`). Target-issued cookies (CSRF, preferences) stay readable.
 */
export function currentWireSecrets(input: {
  readonly secrets: readonly NamedSecret[]
  readonly personas: Grant['personas']
  readonly rotation: {
    readonly persona: string | null
    readonly rawHeaders: Readonly<Record<string, string>>
    readonly vaultCookieNames: readonly string[]
  }
}): NamedSecret[] {
  const builder = createSecretNeedleBuilder()
  for (const persona of input.personas?.values() ?? [])
    builder.addPersona(persona, { refreshFromDisk: false })
  const { persona, rawHeaders, vaultCookieNames } = input.rotation
  const vaultNames = new Set(vaultCookieNames)
  const placeholder = `[persona:${persona ?? 'session'}:secret]`
  for (const [name, value] of Object.entries(rawHeaders)) {
    if (name.toLowerCase() !== 'set-cookie') continue
    for (const pair of cookieHeaderPairs(value, true)) {
      const eq = pair.indexOf('=')
      const cookie = pair.slice(0, eq).trim()
      if (eq > 0 && vaultNames.has(cookie))
        builder.addCookiePair(placeholder, cookie, pair.slice(eq + 1), 'primary_credential')
    }
  }
  return [...input.secrets, ...builder.build()]
}

/** The body and header plane of one exchange as the agent (and the round ledger) reads it. */
export type ExactWireView = Readonly<Pick<BrokerRawCapture, 'body' | 'headers'>>

/** One raw capture's agent view: every header value and the body exact-scrubbed of `secrets` (nothing else). */
export function exactScrubbedWireView(
  raw: ExactWireView,
  secrets: readonly NamedSecret[],
): ExactWireView {
  return {
    headers: Object.fromEntries(
      Object.entries(raw.headers).map(([k, v]) => [k, redactExactValues(v, secrets)]),
    ),
    body: redactExactValues(raw.body, secrets),
  }
}

/**
 * The agent view of one live page hop, scrubbed with the needles a `kovo.http` hop uses. `null`: the broker delivered
 * no capture, or one without its header plane, so the hop keeps the broker's redacted projection.
 */
export function pageHopWireView(
  raw: { readonly body: string; readonly headers: HeaderBag } | null,
  exchange: Pick<BrokerExchangeResult, 'personaHandle' | 'wireCredentialProvenance'>,
  grant: Pick<Grant, 'personas' | 'secrets'>,
): ExactWireView | null {
  const headers = raw?.headers ?? null
  if (raw === null || headers === null) return null
  const rotation = {
    persona: exchange.personaHandle,
    rawHeaders: headers,
    vaultCookieNames: exchange.wireCredentialProvenance?.vaultCookieNames ?? [],
  }
  const secrets = currentWireSecrets({
    secrets: grant.secrets ?? [],
    personas: grant.personas,
    rotation,
  })
  return exactScrubbedWireView({ body: raw.body, headers }, secrets)
}
