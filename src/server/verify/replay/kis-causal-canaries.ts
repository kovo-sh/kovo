/**
 * The host-minted values of a causal capsule, read two ways that never mix:
 *
 *   - {@link causalCapsuleCanaries}: its owned mint records. A planted secret belongs to the principal whose own recorded
 *     request sent it, a state-delta mint is the prober's effect marker, and any other host mint has no principal owner;
 *   - {@link causalCapsuleShieldStrings}: what redaction keeps verbatim. A superset: a header value the kernel compares by
 *     equality is shielded, but it is no mint, so it never becomes a canary record.
 *
 * Pure, zero I/O.
 */
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import type { HostCanaryPurpose } from '../../kernel/support/formatted-canary-custody.ts'
import { wireCarriesMint } from '../coding-prove/prove-handle-subst.ts'
import { causalRequestMints, type KisCausalProofInput } from './kis-causal-capsule.ts'
import type { KisCanary, KisPersona } from './kernel-input-snapshot.ts'

type LedgerArm = KisCausalProofInput['ledger'][number]

/** `causal_host_mint`: a nonce, callback canary or challenge the host minted; nobody's data. */
const PURPOSE_OF_ROLE = {
  effect: 'attacker_mutation',
  planted_secret: 'victim_seed',
  host: 'causal_host_mint',
} as const satisfies Record<string, HostCanaryPurpose | 'causal_host_mint'>

/** Whether the arm's own recorded request sent `value`: a cited arm that never did planted nothing. */
const sentMint = (arm: LedgerArm, value: string): boolean =>
  [arm.pathAndQuery, arm.requestBody, JSON.stringify(arm.requestJson)].some(
    plane => typeof plane === 'string' && wireCarriesMint(plane, value),
  )

/** The capsule's mint records, each owned by the principal of the arm that sent it (`host`: no recorded principal did). */
export function causalCapsuleCanaries(
  c: KisCausalProofInput,
  personas: ReadonlyMap<string, KisPersona>,
): KisCanary[] {
  return causalRequestMints(c).flatMap(({ role, value, sentBy }): KisCanary[] => {
    if (value === '') return []
    const cited = c.ledger.find(e => e.exchangeId === sentBy)
    const arm = cited !== undefined && sentMint(cited, value) ? cited : undefined
    const owner = arm?.actorPersona || null
    return [
      {
        value,
        purpose: PURPOSE_OF_ROLE[role],
        ownerPersona: owner ?? 'host',
        ownerTenant:
          owner === null ? null : (arm?.tenant ?? personas.get(owner)?.tenantRef ?? null),
        mintedInExchangeId: arm?.exchangeId ?? null,
        mintedSeq: arm?.seq ?? null,
      },
    ]
  })
}

/** Every value redaction must keep byte-exact for the kernel to re-derive its verdict. */
export const causalCapsuleShieldStrings = (c: KisCausalProofInput): readonly string[] =>
  [
    ...causalRequestMints(c).map(m => m.value),
    ...(c.family === 'missing_authentication' ? anonProbeValues(c) : []),
  ].filter(v => v !== '')

/**
 * C101 M3: the credential-free probe's non-credential header values. The kernel's zero-owner-secret scan compares them
 * to every credentialed plane by equality, and `redact()` masks a value under a credential-named JSON key on one side
 * only (a session-bound anti-forgery token echoed in an owner response field), so a sanitized capsule would replay a
 * rejected carried secret as confirmed. Shielding them keeps that equality on both sides (a sensitive header name is
 * never shielded; its value is fingerprinted by the sanitizer and the kernel already rejects a credentialed probe).
 */
function anonProbeValues(
  c: Extract<KisCausalProofInput, { readonly family: 'missing_authentication' }>,
): readonly string[] {
  const probe = c.ledger.find(e => e.exchangeId === c.probe)
  return Object.entries(probe?.requestHeaders ?? {}).flatMap(([k, v]) =>
    isSensitiveHttpHeaderName(k) ? [] : [v],
  )
}
