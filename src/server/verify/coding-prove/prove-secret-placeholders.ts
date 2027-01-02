/**
 * `user.secret(slot)` placeholder custody (`layer: verify`): the ONE resolver of registered vault placeholders in a
 * script-built text carrier, shared by `user.loginAs` external-flow sends (`prove-auth-handshake.ts`) and
 * `user.newPage()` fills (`prove-playwright-page-io.ts`). A placeholder resolves only at a wire origin the persona's
 * vault login is registered on (`personaLoginOrigins`) and only while the vault holds the slot; anything else refuses
 * the whole carrier (fail closed: no partial substitution). Every resolved value returns as a `NamedSecret` carrying
 * its stable `[redacted:kovo.secret:<persona>:<slot>]` label, which the caller masks on every egress.
 *
 * A host-minted ephemeral credential (`kovo.users.disposable()`, `prove-disposable-pool.ts`) rides the same registry:
 * it resolves at any in-scope origin (`allowedOrigins`) and only while its disposable lease is live; a retired lease's
 * placeholder refuses the whole carrier (`secret_retired`), never sending a dead account's credential.
 *
 * A `kovo.mint('stepUpFactor')` handle (`prove-step-up-factor-mint.ts`) rides it too: a request draws its code from the
 * host-held factor as it is sent, at the persona's own login origins only, on `kovo.http` hops as well. One request
 * carries one code however many carriers hold a handle ({@link RequestFactors}); a later request in the same time step
 * is refused (`factor_step_spent`), never sent the used code again.
 *
 * A value is written in the grammar of the text that carries it ({@link SecretCarrier}): a password holding `&`, `+`, `%`,
 * `"` or `\` reaches the target as itself, never as a stray form field or a malformed JSON document.
 */
import type {
  FactorAsk,
  FactorCode,
  FactorSender,
  FactorValidity,
} from '../../boundary/auth/factor-custody.ts'
import { hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  liveLeaseValue,
  type DisposableLease,
  type EphemeralMint,
} from './prove-disposable-pool.ts'
import type { RoundState } from './prove-round-state.ts'

/** One registered placeholder: a vault persona slot (`user.secret`), a lease's ephemeral mint or a step-up factor. */
export type SecretPlaceholderEntry =
  | { readonly kind: 'vault'; readonly persona: string; readonly slot: string }
  | { readonly kind: 'ephemeral'; readonly lease: DisposableLease; readonly mint: EphemeralMint }
  | {
      readonly kind: 'factor'
      readonly persona: string
      readonly validity: FactorValidity
      /** Every code this handle put on a carrier (masked out of the round's handshake ledger). */
      readonly issued: Set<string>
    }

/** The round's placeholder registry and the vault port it resolves through (an `AuthHandshakeSession` is one). */
export interface SecretPlaceholderCustody {
  readonly placeholders: Map<string, SecretPlaceholderEntry>
  readonly port: {
    /** The run's in-scope origins (the only origins an ephemeral mint resolves at). */
    readonly allowedOrigins: ReadonlySet<string>
    /** Origins a persona's vault login is registered on (the only origins its placeholders resolve at). */
    readonly personaLoginOrigins: (persona: string) => ReadonlySet<string>
    /** Raw vault secret of a persona slot, `null` when the vault holds none. */
    readonly vaultSecret: (persona: string, slot: string) => string | null
    /** The code of a persona's host-held second factor right now (`FactorAsk`), `null`: none held. */
    readonly stepUpFactorCode: (persona: string, ask: FactorAsk) => FactorCode | null
  }
}

/**
 * The factor codes of ONE request, shared by all of its carriers.
 *  - `peek`: the check before the request is sent. It spends no time step, and its codes never reach a carrier.
 *  - `draw`: the send. A deferred send of the same request (its first attempt never left the host) keeps its code while
 *    that code's time step lasts, then draws the next one.
 */
export interface RequestFactors {
  readonly mode: FactorAsk['mode']
  readonly sender: FactorSender
  readonly codes: Map<string, Extract<FactorCode, { kind: 'code' }>>
}

export const requestFactors = (mode: FactorAsk['mode'], sender: FactorSender): RequestFactors => ({
  mode,
  sender,
  codes: new Map(),
})

/**
 * What a text a placeholder rides in is:
 *  - `plain`: a header value or a page fill, sent as it is.
 *  - `body`: a serialized request body. `headers` are the request's own, whose `content-type` names a url-encoded form.
 */
export type SecretCarrier =
  | { readonly kind: 'plain' }
  | { readonly kind: 'body'; readonly headers: HeaderBag }

export const PLAIN_CARRIER: SecretCarrier = Object.freeze({ kind: 'plain' })

/** How `carrier` spells a raw value inside `text` (the text as the script built it, placeholders still in place). */
function valueSpelling(carrier: SecretCarrier, text: string): (value: string) => string {
  const verbatim = (value: string): string => value
  switch (carrier.kind) {
    case 'plain':
      return verbatim
    case 'body':
      if (hasMediaType(carrier.headers, 'application/x-www-form-urlencoded'))
        return encodeURIComponent
      // A placeholder is no JSON token of its own, so a body that parses holds it inside a string literal.
      return parseWireJsonText(text).kind === 'invalid_or_truncated'
        ? verbatim
        : value => JSON.stringify(value).slice(1, -1)
    default:
      return assertNever(carrier)
  }
}

export type SecretRefused =
  | {
      readonly kind: 'refused'
      readonly reason: 'secret_foreign_origin'
      /** The origins the placeholder does resolve at. */
      readonly acceptedOrigins: readonly string[]
    }
  | {
      readonly kind: 'refused'
      /** The host no longer holds a value behind the placeholder. */
      readonly reason: 'secret_retired'
      readonly placeholderKind: SecretPlaceholderEntry['kind']
    }
  | {
      readonly kind: 'refused'
      readonly reason: 'factor_step_spent'
      /** Milliseconds until the factor's next time step, whose code is unused. */
      readonly retryAfterMs: number
    }

export type SecretRefusal = SecretRefused['reason']

export type SecretResolution =
  | { readonly kind: 'resolved'; readonly text: string; readonly used: readonly NamedSecret[] }
  | SecretRefused

function secretLabel(entry: SecretPlaceholderEntry): string {
  switch (entry.kind) {
    case 'vault':
      return `[redacted:kovo.secret:${entry.persona}:${entry.slot}]`
    case 'ephemeral':
      return `[redacted:kovo.disposable:d${entry.lease.ordinal}:${entry.mint}]`
    case 'factor':
      return `[redacted:kovo.factor:${entry.persona}:${entry.validity}]`
    default:
      return assertNever(entry)
  }
}

/** The raw value one entry substitutes at `origin`, or why the carrier is refused. */
function entryValue(
  custody: SecretPlaceholderCustody,
  entry: SecretPlaceholderEntry,
  origin: string,
  factors: RequestFactors,
): { readonly kind: 'value'; readonly value: string } | SecretRefused {
  const accepted =
    entry.kind === 'ephemeral'
      ? custody.port.allowedOrigins
      : custody.port.personaLoginOrigins(entry.persona)
  if (!accepted.has(origin))
    return { kind: 'refused', reason: 'secret_foreign_origin', acceptedOrigins: [...accepted] }
  const retired: SecretRefused = {
    kind: 'refused',
    reason: 'secret_retired',
    placeholderKind: entry.kind,
  }
  if (entry.kind === 'ephemeral') {
    const value = liveLeaseValue(entry.lease, entry.mint)
    return value === null ? retired : { kind: 'value', value }
  }
  if (entry.kind === 'factor') {
    const factor = secretLabel(entry)
    const { mode, sender, codes } = factors
    let held = codes.get(factor)
    if (held === undefined || Date.now() >= held.validUntilMs) {
      const drawn = custody.port.stepUpFactorCode(entry.persona, {
        validity: entry.validity,
        mode,
        sender,
      })
      if (drawn === null) return retired
      if (drawn.kind === 'step_spent')
        return { kind: 'refused', reason: 'factor_step_spent', retryAfterMs: drawn.retryAfterMs }
      held = drawn
      codes.set(factor, held)
    }
    if (mode === 'draw') entry.issued.add(held.code)
    return { kind: 'value', value: held.code }
  }
  const value = custody.port.vaultSecret(entry.persona, entry.slot)
  return value === null ? retired : { kind: 'value', value }
}

/** Whether `text` carries any registered placeholder (a carrier that may never hold one fails closed on it). */
export function holdsSecretPlaceholder(custody: SecretPlaceholderCustody, text: string): boolean {
  for (const placeholder of custody.placeholders.keys()) if (text.includes(placeholder)) return true
  return false
}

/** `text` with every registered placeholder replaced by its stable label (a transcript / log form; never a value). */
export function labelSecretPlaceholders(custody: SecretPlaceholderCustody, text: string): string {
  let out = text
  for (const [placeholder, entry] of custody.placeholders)
    if (out.includes(placeholder)) out = out.split(placeholder).join(secretLabel(entry))
  return out
}

/** Resolve every registered placeholder `text` carries for a send to `origin` (module doc). */
export function resolveSecretPlaceholders(
  custody: SecretPlaceholderCustody,
  carrier: SecretCarrier,
  text: string,
  origin: string,
  factors: RequestFactors,
): SecretResolution {
  const out = substituteCarried(carriedIn([custody], text), carrier, text, origin, factors)
  return out.kind === 'refused' ? out : { kind: 'resolved', text: out.wire, used: out.used }
}

/** One registered placeholder a text carries, with the registry that holds it. */
interface CarriedPlaceholder {
  readonly custody: SecretPlaceholderCustody
  readonly placeholder: string
  readonly entry: SecretPlaceholderEntry
}

const carriedIn = (
  custodies: readonly SecretPlaceholderCustody[],
  text: string,
): readonly CarriedPlaceholder[] =>
  custodies.flatMap(custody =>
    [...custody.placeholders]
      .filter(([placeholder]) => text.includes(placeholder))
      .map(([placeholder, entry]) => ({ custody, placeholder, entry })),
  )

/** The ONE substitution: every `carried` placeholder of `text`, or the first refusal (no partial substitution). */
function substituteCarried(
  carried: readonly CarriedPlaceholder[],
  carrier: SecretCarrier,
  text: string,
  origin: string,
  factors: RequestFactors,
): Extract<VaultSubstitution, { kind: 'substituted' }> | SecretRefused {
  let wire = text
  let labeled = text
  const used: NamedSecret[] = []
  if (carried.length === 0) return { kind: 'substituted', wire, labeled, slots: 0, used }
  const spell = valueSpelling(carrier, text)
  for (const { custody, placeholder, entry } of carried) {
    const resolved = entryValue(custody, entry, origin, factors)
    if (resolved.kind === 'refused') return resolved
    wire = wire.split(placeholder).join(spell(resolved.value))
    labeled = labeled.split(placeholder).join(secretLabel(entry))
    used.push({ placeholder: secretLabel(entry), value: resolved.value })
  }
  return { kind: 'substituted', wire, labeled, slots: used.length, used }
}

/** The round (or sub-round) member holding every placeholder registry the round opened (`openRoundAuthHandshake`). */
type SecretCustodyRound = Pick<RoundState, 'secretCustody'>

/**
 * Whether any of `texts` carries the recorded label of a `stepUpFactor` handle: a replay built from a recorded request
 * would send the label as a wrong code, and its refusal would pass for the target's own denial.
 */
export function carriesFactorLabel(
  custodies: readonly SecretPlaceholderCustody[],
  texts: readonly string[],
): boolean {
  return custodies.some(custody =>
    [...custody.placeholders.values()].some(
      entry => entry.kind === 'factor' && texts.some(text => text.includes(secretLabel(entry))),
    ),
  )
}

/** Whether any of `texts` carries a placeholder of a persona's own secret: a vault value or factor code, never a lease's. */
export const carriesPersonaSecret = (
  custodies: readonly SecretPlaceholderCustody[],
  texts: readonly string[],
): boolean =>
  custodies.some(custody =>
    [...custody.placeholders].some(
      ([placeholder, entry]) =>
        entry.kind !== 'ephemeral' && texts.some(text => text.includes(placeholder)),
    ),
  )

/** Bind `custody` to its round, so a raw `kovo.http` hop of that round can refuse its placeholders. */
export function bindRoundSecretCustody(
  round: SecretCustodyRound,
  custody: SecretPlaceholderCustody,
): void {
  round.secretCustody.push(custody)
}

/**
 * Whether any of `texts` carries a credential placeholder registered on `round` (live, excluded, or an earlier round's
 * retired one; a `stepUpFactor` handle is no credential placeholder). A raw hop never substitutes one: it would put the
 * literal placeholder token on the wire, so the hop fails closed before it is sent.
 */
export function carriesRoundSecretPlaceholder(
  round: SecretCustodyRound,
  texts: readonly string[],
): boolean {
  return roundSecretCustodyOf(round).some(custody =>
    [...custody.placeholders].some(
      ([placeholder, entry]) =>
        entry.kind !== 'factor' && texts.some(text => text.includes(placeholder)),
    ),
  )
}

/** Every `stepUpFactor` handle registered in `custodies` (a hop carrying one is no stale mint handle). */
export function factorHandlesOf(
  custodies: readonly SecretPlaceholderCustody[],
): ReadonlySet<string> {
  return new Set(
    custodies.flatMap(custody =>
      [...custody.placeholders].flatMap(([handle, e]) => (e.kind === 'factor' ? [handle] : [])),
    ),
  )
}

/** The personas whose factor handles any of `texts` carries, by validity. */
export function factorPersonasIn(
  custodies: readonly SecretPlaceholderCustody[],
  texts: readonly string[],
): Readonly<Record<FactorValidity, readonly string[]>> {
  const personas = { derived: new Set<string>(), decoy: new Set<string>() }
  for (const custody of custodies)
    for (const [handle, entry] of custody.placeholders)
      if (entry.kind === 'factor' && texts.some(text => text.includes(handle)))
        personas[entry.validity].add(entry.persona)
  return { derived: [...personas.derived], decoy: [...personas.decoy] }
}

/** Every placeholder registry bound to `round` (`bindRoundSecretCustody`), in bind order. */
export function roundSecretCustodyOf(
  round: SecretCustodyRound,
): readonly SecretPlaceholderCustody[] {
  return round.secretCustody
}

/** One text carrier with its vault placeholders substituted: the wire form and its labeled (record) twin. */
export type VaultSubstitution =
  | {
      readonly kind: 'substituted'
      readonly wire: string
      readonly labeled: string
      readonly slots: number
      /** Every substituted raw value with its stable label (the caller masks its echo on every egress). */
      readonly used: readonly NamedSecret[]
    }
  | SecretRefused
  /** A raw hop's credential placeholder. */
  | { readonly kind: 'refused'; readonly reason: 'secret_not_factor' }

/** What a hop may substitute: `stepUpFactor` handles only (raw `kovo.http`), or credentials too (`kovo.jar()`). */
export type SecretPlaneKind = 'factors_only' | 'substitute_vault'

/**
 * Substitute every `user.secret(slot)` / `kovo.users.disposable()` placeholder and `stepUpFactor` handle `text` carries for a
 * send to `origin`, in ONE pass yielding both the wire form (values as `carrier` spells them) and the labeled form (stable
 * labels, never a value: the form a round records). On a `factors_only` plane every placeholder but a `stepUpFactor` handle refuses the whole carrier before any
 * code is drawn, whatever the caller checked earlier.
 */
export function substituteVaultPlaceholders(
  plane: SecretPlaneKind,
  custodies: readonly SecretPlaceholderCustody[],
  carrier: SecretCarrier,
  text: string,
  origin: string,
  factors: RequestFactors,
): VaultSubstitution {
  const carried = carriedIn(custodies, text)
  if (plane === 'factors_only' && carried.some(c => c.entry.kind !== 'factor'))
    return { kind: 'refused', reason: 'secret_not_factor' }
  return substituteCarried(carried, carrier, text, origin, factors)
}
