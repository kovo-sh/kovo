/**
 * Host-custodied `user.secret(slot)` substitution on a `kovo.jar()` hop (`layer: verify`).
 *
 * A raw `kovo.http` hop never substitutes a vault placeholder (`refuse_placeholders`: zero hops). A `kovo.jar()` hop
 * (`substitute_vault`) replays a login that needs the persona's vault value: every placeholder in its header / string
 * body carriers resolves (through `substituteVaultPlaceholders`) at the hop's resolved origin into the WIRE form only,
 * while the round records the LABELED form (`[redacted:kovo.secret:<persona>:<slot>]`), so no plaintext reaches the
 * round ledger, the script, snapshots or HARs. A placeholder in the URL (it would ride the recorded path / query) or in
 * a structured wire body (multipart / binary), a foreign origin, a missing slot or an ephemeral mint refuses the hop
 * fail closed before any arm or hop is sent.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  holdsSecretPlaceholder,
  substituteVaultPlaceholders,
  type SecretPlaceholderCustody,
} from './prove-secret-placeholders.ts'

/** How a prepared hop treats round secret placeholders (chosen by the host API that sends it, never the script). */
export type HopSecretPlane =
  | { readonly kind: 'refuse_placeholders' }
  | {
      readonly kind: 'substitute_vault'
      /** The registries of the round that OWNS the jar (an `afterEach` sub-round shares its owner's placeholders). */
      readonly custody: readonly SecretPlaceholderCustody[]
    }

/** A prepared hop's vault substitution: `none`, or the labeled request the round records beside the wire form. */
export type HopVaultSecrets =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'substituted'
      readonly labeledHeaders: NonNullable<HeaderBag>
      readonly labeledBody: string | undefined
      /** Placeholder occurrences substituted (telemetry; >= 1). */
      readonly slots: number
    }

export const NO_HOP_VAULT_SECRETS: HopVaultSecrets = Object.freeze({ kind: 'none' })

/** Counter: a `kovo.jar()` hop carried >= 1 host-substituted vault value. */
export const JAR_VAULT_SECRET_SUBSTITUTED_COUNTER = 'coding_prove.auth_jar.vault_secret_substituted'

const JAR_SECRET_USAGE =
  "jar.fetch('/login', { method: 'POST', json: { email: owner.secret('email'), password: owner.secret('password') } })"

const jarSecretMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.jar: ${problem}`,
    JAR_SECRET_USAGE,
    'secret_placeholder_unsubstituted',
  )

/** The hop's mint-resolved carriers (placeholders still opaque) the substitution reads. */
export interface HopSecretCarriers {
  readonly resolvedHref: string
  readonly origin: string
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedBody: string | undefined
  /** The structured wire body's handle carrier text (`undefined`: a plain string / JSON body). */
  readonly wireBodyCarrier: string | undefined
}

/**
 * Substitute a `kovo.jar()` hop's vault placeholders (module doc). Returns the wire headers / body (unchanged when the
 * hop carries none) and the labeled record form; throws a catchable `sandbox_api_misuse` on any refusal.
 */
export function substituteHopVaultSecrets(
  custody: readonly SecretPlaceholderCustody[],
  hop: HopSecretCarriers,
): {
  readonly headers: NonNullable<HeaderBag>
  readonly body: string | undefined
  readonly secrets: HopVaultSecrets
} {
  const holds = (text: string): boolean => custody.some(c => holdsSecretPlaceholder(c, text))
  if (holds(hop.resolvedHref)) {
    throw jarSecretMisuse(
      'fetch refuses a user.secret() placeholder in the URL; send it in a header or the body',
    )
  }
  if (hop.wireBodyCarrier !== undefined && holds(hop.wireBodyCarrier)) {
    throw jarSecretMisuse(
      'fetch substitutes user.secret() only in headers and string / JSON bodies',
    )
  }
  let slots = 0
  const substitute = (text: string): { readonly wire: string; readonly labeled: string } => {
    const out = substituteVaultPlaceholders(custody, text, hop.origin)
    if (out.kind === 'refused') {
      throw jarSecretMisuse(
        out.reason === 'secret_not_vault'
          ? 'fetch refuses kovo.users.disposable() placeholders; they resolve in loginAs steps only'
          : `fetch refused a user.secret() placeholder (${out.reason}) at ${hop.origin}`,
      )
    }
    slots += out.slots
    return out
  }
  const headers = Object.entries(hop.resolvedHeaders).map(([name, value]) => {
    const out = substitute(String(value))
    return { name, wire: out.wire, labeled: out.labeled }
  })
  const wireHeaders = Object.fromEntries(headers.map(h => [h.name, h.wire]))
  const labeledHeaders = Object.fromEntries(headers.map(h => [h.name, h.labeled]))
  const body = hop.resolvedBody === undefined ? undefined : substitute(hop.resolvedBody)
  if (slots === 0) {
    return { headers: hop.resolvedHeaders, body: hop.resolvedBody, secrets: NO_HOP_VAULT_SECRETS }
  }
  return {
    headers: wireHeaders,
    body: body?.wire,
    secrets: Object.freeze({
      kind: 'substituted',
      labeledHeaders: Object.freeze(labeledHeaders),
      labeledBody: body?.labeled,
      slots,
    }),
  }
}
