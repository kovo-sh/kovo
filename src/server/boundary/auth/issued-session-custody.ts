/**
 * The session headers one browser sign-in keeps: its candidates per origin (`issued-session-headers.ts`), each proven by
 * replay (`issued-session-header-proof.ts`) against this account's own earlier sign-in. That is the first half of a pair
 * when there is one, else the stored session, which already knows the headers it qualified: a refresh whose values
 * changed again takes one sign-in. No other persona's session is ever sent or written, and none is read here.
 */
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import type { Throttled } from './sign-in-failure.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { heldHeaders } from '../custody/vault-header-custody.ts'
import {
  proveSessionHeaders,
  type HeaderComparison,
  type SessionHeaderProof,
  type SessionHeaderProofInput,
  type SignInGeneration,
} from './issued-session-header-proof.ts'
import type { SessionHeaderCandidates } from './issued-session-headers.ts'

/** Which sign-in of a login this is. There is no third: a second one always has what it needs to decide. */
export type SignInPass =
  | { readonly kind: 'first' }
  | { readonly kind: 'second'; readonly first: SignInGeneration }

export type ProvenOrigin = Exclude<SessionHeaderProof, { kind: 'needs_second_sign_in' }>

export type IssuedHeaderProofs =
  | { readonly kind: 'decided'; readonly byOrigin: ReadonlyMap<string, ProvenOrigin> }
  | Extract<SessionHeaderProof, { kind: 'needs_second_sign_in' }>

const lowerNames = (headers: Iterable<readonly [string, string]>): Map<string, string> =>
  new Map([...headers].map(([name, value]) => [name.toLowerCase(), value]))

function comparisonFor(
  origin: string,
  pass: SignInPass,
  held: MintedPersonaSession | null,
): HeaderComparison {
  if (pass.kind === 'second')
    return { kind: 'pair', values: lowerNames(pass.first.byOrigin.get(origin) ?? []) }
  const companions = Object.entries(held?.headerCustody?.companions[origin] ?? {})
  return {
    kind: 'held',
    values: lowerNames(held === null ? [] : (heldHeaders(held).get(origin) ?? [])),
    companions: lowerNames(companions),
  }
}

/** Prove every origin's candidates. One second sign-in serves all origins, so the first that needs it ends the pass. */
export async function proveIssuedSessionHeaders(
  input: Omit<SessionHeaderProofInput, 'candidates' | 'compared' | 'verifyUrl'> & {
    readonly candidates: ReadonlyMap<string, SessionHeaderCandidates>
    readonly verifyUrl: URL | null
    readonly pass: SignInPass
    /** The persona's stored session, read only. */
    readonly held: MintedPersonaSession | null
  },
): Promise<Result<IssuedHeaderProofs, Throttled>> {
  const { candidates: byOrigin, verifyUrl, pass, held, ...shared } = input
  const pages = [...(verifyUrl === null ? [] : [verifyUrl.href]), ...input.pages]
  const proofs = new Map<string, ProvenOrigin>()
  for (const [origin, candidates] of byOrigin) {
    const proof = await proveSessionHeaders({
      ...{ ...shared, pages, candidates },
      compared: comparisonFor(origin, pass, held),
      verifyUrl: verifyUrl?.origin === origin ? verifyUrl.href : null,
    })
    if (isErr(proof)) return proof
    if (proof.value.kind === 'needs_second_sign_in') return ok(proof.value)
    proofs.set(origin, proof.value)
  }
  return ok({ kind: 'decided', byOrigin: proofs })
}
