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
 * A `kovo.mint('stepUpFactor')` handle (`prove-step-up-factor-mint.ts`) rides it too: every resolution computes the code
 * anew from the host-held factor, at the persona's own login origins only, on `kovo.http` hops as well. One request
 * carries one code however many carriers hold a handle ({@link RequestFactorCodes}); a later request in the same time step
 * is refused (`factor_step_spent`), never sent the used code again.
 */
import type { FactorCode, FactorValidity } from '../../boundary/auth/factor-custody.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  liveLeaseValue,
  type DisposableLease,
  type EphemeralMint,
} from './prove-disposable-pool.ts'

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
    /** The code of a persona's host-held second factor right now (a derived one spends its time step), `null`: none held. */
    readonly stepUpFactorCode: (persona: string, validity: FactorValidity) => FactorCode | null
  }
}

/** The factor codes one request carries, by factor: a fresh map per request, shared by all of its carriers. */
export type RequestFactorCodes = Map<string, string>

type SecretRefused =
  | {
      readonly kind: 'refused'
      readonly reason: 'secret_foreign_origin' | 'secret_retired'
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
  codes: RequestFactorCodes,
): { readonly kind: 'value'; readonly value: string } | SecretRefused {
  const refused = (reason: 'secret_foreign_origin' | 'secret_retired'): SecretRefused => ({
    kind: 'refused',
    reason,
  })
  if (entry.kind === 'ephemeral') {
    if (!custody.port.allowedOrigins.has(origin)) return refused('secret_foreign_origin')
    const value = liveLeaseValue(entry.lease, entry.mint)
    return value === null ? refused('secret_retired') : { kind: 'value', value }
  }
  if (!custody.port.personaLoginOrigins(entry.persona).has(origin))
    return refused('secret_foreign_origin')
  if (entry.kind === 'factor') {
    const factor = secretLabel(entry)
    let code = codes.get(factor)
    if (code === undefined) {
      const drawn = custody.port.stepUpFactorCode(entry.persona, entry.validity)
      if (drawn === null) return refused('secret_retired')
      if (drawn.kind === 'step_spent')
        return { kind: 'refused', reason: 'factor_step_spent', retryAfterMs: drawn.retryAfterMs }
      code = drawn.code
      codes.set(factor, code)
    }
    entry.issued.add(code)
    return { kind: 'value', value: code }
  }
  const value = custody.port.vaultSecret(entry.persona, entry.slot)
  return value === null ? refused('secret_foreign_origin') : { kind: 'value', value }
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
  text: string,
  origin: string,
  codes: RequestFactorCodes,
): SecretResolution {
  let out = text
  const used: NamedSecret[] = []
  for (const [placeholder, entry] of custody.placeholders) {
    if (!text.includes(placeholder)) continue
    const resolved = entryValue(custody, entry, origin, codes)
    if (resolved.kind === 'refused') return resolved
    used.push({ placeholder: secretLabel(entry), value: resolved.value })
    out = out.split(placeholder).join(resolved.value)
  }
  return { kind: 'resolved', text: out, used }
}

/**
 * Round state -> every placeholder registry the round opened (`openRoundAuthHandshake`). Keyed on the round state (a
 * `WeakMap`): disposed with its round, never an unbounded run map.
 */
const ROUND_SECRET_CUSTODY = new WeakMap<object, SecretPlaceholderCustody[]>()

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

/** Bind `custody` to its round, so a raw `kovo.http` hop of that round can refuse its placeholders. */
export function bindRoundSecretCustody(round: object, custody: SecretPlaceholderCustody): void {
  const bound = ROUND_SECRET_CUSTODY.get(round)
  if (bound === undefined) ROUND_SECRET_CUSTODY.set(round, [custody])
  else bound.push(custody)
}

/**
 * Whether any of `texts` carries a credential placeholder registered on `round` (live, excluded, or an earlier round's
 * retired one; a `stepUpFactor` handle is no credential placeholder). A raw hop never substitutes one: it would put the
 * literal placeholder token on the wire, so the hop fails closed before it is sent.
 */
export function carriesRoundSecretPlaceholder(round: object, texts: readonly string[]): boolean {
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

/** Every placeholder registry bound to `round` (`bindRoundSecretCustody`), in bind order. */
export function roundSecretCustodyOf(round: object): readonly SecretPlaceholderCustody[] {
  return ROUND_SECRET_CUSTODY.get(round) ?? []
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
  /** An ephemeral mint rides `loginAs` flows only. */
  | { readonly kind: 'refused'; readonly reason: 'secret_not_vault' }

/**
 * Substitute every `user.secret(slot)` placeholder and `stepUpFactor` handle `text` carries for a send to `origin`, in ONE pass yielding both the
 * wire form (raw vault values) and the labeled form (stable labels, never a value: the form a round records). A
 * `kovo.users.disposable()` placeholder refuses the whole carrier (its 429 lease exclusion rides `loginAs` hops only).
 */
export function substituteVaultPlaceholders(
  custodies: readonly SecretPlaceholderCustody[],
  text: string,
  origin: string,
  codes: RequestFactorCodes,
): VaultSubstitution {
  let wire = text
  let labeled = text
  let slots = 0
  const used: NamedSecret[] = []
  for (const custody of custodies) {
    for (const [placeholder, entry] of custody.placeholders) {
      if (!text.includes(placeholder)) continue
      if (entry.kind === 'ephemeral') return { kind: 'refused', reason: 'secret_not_vault' }
      const resolved = entryValue(custody, entry, origin, codes)
      if (resolved.kind === 'refused') return resolved
      wire = wire.split(placeholder).join(resolved.value)
      labeled = labeled.split(placeholder).join(secretLabel(entry))
      used.push({ placeholder: secretLabel(entry), value: resolved.value })
      slots++
    }
  }
  return { kind: 'substituted', wire, labeled, slots, used }
}
