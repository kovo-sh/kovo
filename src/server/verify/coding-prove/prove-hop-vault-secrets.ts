/**
 * Host-custodied `user.secret(slot)` substitution on a `kovo.jar()` hop (`layer: verify`).
 *
 * A raw `kovo.http` hop substitutes `kovo.mint('stepUpFactor')` handles only (`factors_only`): any credential
 * placeholder refuses it with zero hops. A `kovo.jar()` hop (`substitute_vault`) replays a login that
 * needs the persona's vault value: every placeholder in its header / string
 * body carriers resolves (through `substituteVaultPlaceholders`) at the hop's resolved origin into the WIRE form only,
 * while the round records the LABELED form (`[redacted:kovo.secret:<persona>:<slot>]`), so no plaintext reaches the
 * round ledger, the script, snapshots or HARs. A placeholder in the URL (it would ride the recorded path / query) or in
 * a structured wire body (multipart / binary), a foreign origin, a missing slot or a retired lease refuses the hop
 * fail closed before any arm or hop is sent. A target that echoes a substituted value back (a login body reflecting the
 * submitted email, a header mirroring the API key) never hands it to the script either: `maskHopVaultEcho` masks every
 * substituted value out of the hop's recorded response, exactly as `user.loginAs` masks its flow responses.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { RuntimeHttpResponse } from '../../core/ports/kovo-scan-runtime.ts'
import { OWNER_SENDER, type FactorSender } from '../../boundary/auth/factor-custody.ts'
import { redactExactValues, type NamedSecret } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import {
  PLAIN_CARRIER,
  factorPersonasIn,
  holdsSecretPlaceholder,
  requestFactors,
  substituteVaultPlaceholders,
  type RequestFactors,
  type SecretCarrier,
  type SecretPlaceholderCustody,
  type SecretPlaneKind,
  type SecretRefused,
} from './prove-secret-placeholders.ts'

/** How a prepared hop treats round secret placeholders (chosen by the host API that sends it, never the script). */
export type HopSecretPlane =
  | {
      readonly kind: 'factors_only'
      /** The registries of the dispatching round. */
      readonly custody: readonly SecretPlaceholderCustody[]
      /** Whose request spends the time step of a factor code the hop carries. */
      readonly sender: FactorSender
    }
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
      /** Every substituted raw value with its stable label: masked out of the hop's recorded response. */
      readonly masks: readonly NamedSecret[]
    }

export const NO_HOP_VAULT_SECRETS: HopVaultSecrets = Object.freeze({ kind: 'none' })

/** Counter: a `kovo.jar()` hop carried >= 1 host-substituted vault value. */
export const JAR_VAULT_SECRET_SUBSTITUTED_COUNTER = 'coding_prove.auth_jar.vault_secret_substituted'

const JAR_SECRET_USAGE =
  "kovo.jar().fetch(url, { method: 'POST', json: { email: user.secret('email'), password: user.secret('password') } }) " +
  '// an HTML form login: `form: { ... }` in place of `json`'

const RAW_CREDENTIAL_USAGE =
  `${JAR_SECRET_USAGE}; or a new signed-in user: anon.loginAs({ label, steps: [{ request: { method: 'POST', url, ` +
  "json: { email: user.secret('email'), password: user.secret('password') } }, capture: { kind: 'set_cookie' } }] })"

const DISPOSABLE_USAGE =
  "const account = kovo.users.disposable(); await kovo.jar().fetch(signupUrl, { method: 'POST', json: account })"

const FACTOR_USAGE =
  "user.fetch(url, { method: 'POST', json: { otp: kovo.mint('stepUpFactor', { persona: user.id }) } })"

/**
 * A `stepUpFactor` handle asked for a second code in a time step whose code the run already sent: nothing was sent, and
 * a new code exists `retryAfterMs` from now.
 */
export class FactorStepSpentError extends ProveSandboxApiMisuseError {
  readonly retryAfterMs: number
  constructor(surface: string, retryAfterMs: number) {
    super(
      `${surface}: factor_step_spent: this run already sent the persona's one-time code of the current time step; ` +
        `the next code is valid in ${retryAfterMs} ms and nothing was sent`,
      FACTOR_USAGE,
      'secret_placeholder_unsubstituted',
    )
    this.retryAfterMs = retryAfterMs
  }
}

const surfaceOf = (plane: SecretPlaneKind): string =>
  plane === 'factors_only' ? 'user.fetch' : 'kovo.jar'

const hopSecretMisuse = (plane: SecretPlaneKind, problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `${surfaceOf(plane)}: ${problem}`,
    plane === 'factors_only' ? FACTOR_USAGE : JAR_SECRET_USAGE,
    'secret_placeholder_unsubstituted',
  )

/** The refusal of a raw hop that carries a credential placeholder, whichever check of the hop meets it. */
export const rawCredentialMisuse = (): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    'user.fetch: the request carries a user.secret() / kovo.users.disposable() placeholder, which user.fetch never ' +
      'substitutes, so nothing was sent. Send it from a kovo.jar(), which keeps its own cookies: a request that needs ' +
      'both a session and the secret signs in on that jar first',
    RAW_CREDENTIAL_USAGE,
    'secret_placeholder_unsubstituted',
  )

/** What the script does about a placeholder that resolves to no value at the hop's origin. */
function unresolvedMisuse(
  plane: SecretPlaneKind,
  refused: Exclude<SecretRefused, { reason: 'factor_step_spent' }>,
  origin: string,
): ProveSandboxApiMisuseError {
  if (refused.reason === 'secret_foreign_origin')
    return hopSecretMisuse(
      plane,
      `secret_foreign_origin: the placeholder never resolves at ${origin}, so nothing was sent; send this request to ` +
        `an origin its account signs in on (${refused.acceptedOrigins.join(', ') || 'none in scope'})`,
    )
  switch (refused.placeholderKind) {
    case 'ephemeral':
      return new ProveSandboxApiMisuseError(
        `${surfaceOf(plane)}: secret_retired: this kovo.users.disposable() account has ended (its round is over or a ` +
          '429 retired it), so nothing was sent; call kovo.users.disposable() again and sign the new account up first',
        DISPOSABLE_USAGE,
        'secret_placeholder_unsubstituted',
      )
    case 'vault':
      return hopSecretMisuse(
        plane,
        'secret_retired: the host no longer holds the value of this user.secret() slot, so nothing was sent; use ' +
          'another slot or user',
      )
    case 'factor':
      return hopSecretMisuse(
        plane,
        'secret_retired: the host no longer holds the second factor of this user, so nothing was sent; use a user ' +
          'whose factor it holds',
      )
    default:
      return assertNever(refused.placeholderKind)
  }
}

/** The hop's mint-resolved carriers (placeholders still opaque) the substitution reads. */
export interface HopSecretCarriers {
  readonly resolvedHref: string
  readonly origin: string
  readonly resolvedHeaders: NonNullable<HeaderBag>
  readonly resolvedBody: string | undefined
  /** The structured wire body's handle carrier text (`undefined`: a plain string / JSON body). */
  readonly wireBodyCarrier: string | undefined
}

/** The carriers one send of a prepared hop substitutes into. */
type HopSecretText = Pick<HopSecretCarriers, 'resolvedHref' | 'resolvedHeaders' | 'resolvedBody'>

/** One send's wire headers / body and the labeled record form of what the host substituted in them. */
export interface HopWireForm {
  readonly headers: NonNullable<HeaderBag>
  readonly body: string | undefined
  readonly secrets: HopVaultSecrets
}

/** A prepared hop's placeholders, still unsubstituted: `none`, or the draw each send of the hop makes. */
export type HopSecretDraw =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'carried'
      /**
       * The wire form right now of `sent`: the prepared hop, or its chain ablation decoy (the same placeholders beside
       * another chain value). A factor code is drawn anew once its time step is over; throws as `prepare` does.
       */
      readonly draw: (sent: HopSecretText) => HopWireForm
      /** Personas whose valid factor code the hop carries. */
      readonly factorPersonas: readonly string[]
      /** Whether the hop carries any `stepUpFactor` handle. */
      readonly carriesFactor: boolean
    }

export const NO_HOP_SECRETS: HopSecretDraw = Object.freeze({ kind: 'none' })

const planeSender = (plane: HopSecretPlane): FactorSender =>
  plane.kind === 'factors_only' ? plane.sender : OWNER_SENDER

/**
 * Check every placeholder of a hop as a send right now would (origin, slot, carrier, unspent factor step), spending and
 * sending nothing, and return the draw its sends make. Throws a catchable `sandbox_api_misuse` on any refusal.
 */
export function prepareHopSecrets(plane: HopSecretPlane, hop: HopSecretCarriers): HopSecretDraw {
  const sender = planeSender(plane)
  const checked = substituteHopVaultSecrets(plane, hop, requestFactors('peek', sender))
  if (checked.secrets.kind === 'none') return NO_HOP_SECRETS
  const factors = requestFactors('draw', sender)
  const texts = [...Object.values(hop.resolvedHeaders).map(String), hop.resolvedBody ?? '']
  const personas = factorPersonasIn(plane.custody, texts)
  return Object.freeze({
    kind: 'carried',
    draw: ({ resolvedHref, resolvedHeaders, resolvedBody }) =>
      substituteHopVaultSecrets(
        plane,
        { ...hop, resolvedHref, resolvedHeaders, resolvedBody },
        factors,
      ),
    factorPersonas: personas.derived,
    carriesFactor: personas.derived.length + personas.decoy.length > 0,
  })
}

/**
 * Substitute a hop's host-custodied placeholders (module doc). Returns the wire headers / body (unchanged when the
 * hop carries none) and the labeled record form; throws a catchable `sandbox_api_misuse` on any refusal.
 */
export function substituteHopVaultSecrets(
  { kind, custody }: HopSecretPlane,
  hop: HopSecretCarriers,
  factors: RequestFactors,
): HopWireForm {
  const holds = (text: string): boolean => custody.some(c => holdsSecretPlaceholder(c, text))
  if (holds(hop.resolvedHref)) {
    throw hopSecretMisuse(
      kind,
      'a user.secret() / kovo.users.disposable() / stepUpFactor placeholder in the URL is never substituted, so nothing ' +
        'was sent; move it to a header or the `json` / `form` body',
    )
  }
  if (hop.wireBodyCarrier !== undefined && holds(hop.wireBodyCarrier)) {
    throw hopSecretMisuse(
      kind,
      'a multipart (FormData) or binary body holds a user.secret() / kovo.users.disposable() / stepUpFactor ' +
        'placeholder, which the host substitutes only in headers and string / JSON bodies, so nothing was sent; send the ' +
        'field as `json` or `form`',
    )
  }
  let slots = 0
  const masks: NamedSecret[] = []
  const substitute = (
    carrier: SecretCarrier,
    text: string,
  ): { readonly wire: string; readonly labeled: string } => {
    const out = substituteVaultPlaceholders(kind, custody, carrier, text, hop.origin, factors)
    if (out.kind === 'refused') {
      if (out.reason === 'factor_step_spent')
        throw new FactorStepSpentError(surfaceOf(kind), out.retryAfterMs)
      if (out.reason === 'secret_not_factor') throw rawCredentialMisuse()
      throw unresolvedMisuse(kind, out, hop.origin)
    }
    slots += out.slots
    masks.push(...out.used)
    return out
  }
  const headers = Object.entries(hop.resolvedHeaders).map(([name, value]) => {
    const out = substitute(PLAIN_CARRIER, String(value))
    return { name, wire: out.wire, labeled: out.labeled }
  })
  const wireHeaders = Object.fromEntries(headers.map(h => [h.name, h.wire]))
  const labeledHeaders = Object.fromEntries(headers.map(h => [h.name, h.labeled]))
  const body =
    hop.resolvedBody === undefined
      ? undefined
      : substitute({ kind: 'body', headers: hop.resolvedHeaders }, hop.resolvedBody)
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
      masks: Object.freeze(masks),
    }),
  }
}

/** The response carriers of one answered hop a round records (and so a script, snapshot or HAR can read). */
export type HopResponseCarriers = Pick<
  RuntimeHttpResponse,
  'headers' | 'body' | 'trailers' | 'binaryCustody'
>

/**
 * Mask every host-substituted vault value (and its encodings) out of an answered hop's response carriers. A hop that
 * substituted nothing returns its carriers untouched; raw non-UTF-8 custody is masked byte-for-byte in Latin-1 space.
 */
export const maskHopVaultEcho = (
  secrets: HopVaultSecrets,
  res: HopResponseCarriers,
): HopResponseCarriers => (secrets.kind === 'none' ? res : maskHopResponse(secrets.masks, res))

/** `res` with every value of `masks` (and its encodings) replaced by its label on every response carrier. */
export function maskHopResponse(
  masks: readonly NamedSecret[],
  res: HopResponseCarriers,
): HopResponseCarriers {
  const mask = (text: string): string => redactExactValues(text, masks)
  const maskFields = (fields: HopResponseCarriers['headers']): Record<string, string> =>
    Object.fromEntries(Object.entries(fields).map(([name, value]) => [name, mask(value)]))
  const latin1Masks = masks.map(m => ({
    placeholder: m.placeholder,
    value: Buffer.from(m.value, 'utf8').toString('latin1'),
  }))
  const latin1Body = (b64: string): string => Buffer.from(b64, 'base64').toString('latin1')
  const { trailers, binaryCustody } = res
  return {
    headers: maskFields(res.headers),
    body: mask(res.body),
    ...(trailers === undefined ? {} : { trailers: maskFields(trailers) }),
    ...(binaryCustody === undefined
      ? {}
      : {
          binaryCustody: {
            ...binaryCustody,
            bodyBase64: Buffer.from(
              redactExactValues(latin1Body(binaryCustody.bodyBase64), latin1Masks),
              'latin1',
            ).toString('base64'),
          },
        }),
  }
}
