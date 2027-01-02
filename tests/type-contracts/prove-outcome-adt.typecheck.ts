/**
 * c85 W0-ADT compile-time negative suite for the closed 4-arm prove outcome (type-only; never executed, never a
 * `node --test` file). Every `@ts-expect-error` pins an illegal state the ADT makes unrepresentable (a receiptless
 * confirmation, a rejection without a registered reason code or witness, a raw string posing as a registered code);
 * each sits beside a positive control so the suite cannot pass vacuously. Checked by `tsconfig.json` and
 * `tsconfig.strict.json`.
 */
import type { RejectWitness } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import type { RegisteredProofScriptOutcome } from '../../src/server/verify/coding-prove/prove-round-state.ts'
import type { RegisteredRejectCode } from '../../src/server/verify/leads/reject-codes/types.ts'

declare const rawString: string
declare const code: RegisteredRejectCode
declare const witness: RejectWitness
declare const outcome: RegisteredProofScriptOutcome

// --- RegisteredRejectCode: nominal, a raw string never fills it ---
export const okCode: RegisteredRejectCode = code
// @ts-expect-error a raw string is not a registered reject code
export const rawCode: RegisteredRejectCode = rawString
export const widened: string = code

// --- confirmed: only with its host-minted receipt id ---
export const okConfirmed: RegisteredProofScriptOutcome = {
  kind: 'confirmed',
  oracle: 'tenancy_canary',
  round: 2,
  receiptId: 'run:1,2',
}
// @ts-expect-error a confirmation without a receiptId is unrepresentable
export const receiptless: RegisteredProofScriptOutcome = {
  kind: 'confirmed',
  oracle: 'tenancy_canary',
  round: 2,
}
export const roundOneConfirmed: RegisteredProofScriptOutcome = {
  kind: 'confirmed',
  oracle: 'tenancy_canary',
  round: 1,
  receiptId: 'run:1',
}
export const roundThreeConfirmed: RegisteredProofScriptOutcome = {
  kind: 'confirmed',
  oracle: 'tenancy_canary',
  // @ts-expect-error a proof has at most two rounds
  round: 3,
  receiptId: 'run:1',
}

// --- rejected: only with a registered reasonCode AND a RejectWitness ---
export const okRejected: RegisteredProofScriptOutcome = {
  kind: 'rejected',
  oracle: 'tenancy_canary',
  reasonCode: code,
  witness,
}
// @ts-expect-error a rejection without a reasonCode is unrepresentable
export const codeless: RegisteredProofScriptOutcome = { kind: 'rejected', oracle: 'x', witness }
// @ts-expect-error a rejection without a witness is unrepresentable
export const witnessless: RegisteredProofScriptOutcome = {
  kind: 'rejected',
  oracle: 'x',
  reasonCode: code,
}
export const rawRejected: RegisteredProofScriptOutcome = {
  kind: 'rejected',
  oracle: 'x',
  // @ts-expect-error a raw string reasonCode is not a registered reject code
  reasonCode: rawString,
  witness,
}
export const receiptOnRejected: RegisteredProofScriptOutcome = {
  kind: 'rejected',
  oracle: 'x',
  reasonCode: code,
  witness,
  // @ts-expect-error a rejection never carries a receipt id
  receiptId: 'run:1,2',
}

// --- witness: stage + round + trace are all required ---
export const okWitness: RejectWitness = { failedStage: 'probe', round: 2, trace: [] }
// @ts-expect-error a witness without its rejecting round is unrepresentable
export const roundlessWitness: RejectWitness = { failedStage: 'probe', trace: [] }

// --- preflight_refused / errored: no receipt, and errored needs an error class ---
export const okRefused: RegisteredProofScriptOutcome = {
  kind: 'preflight_refused',
  oracle: 'x',
  reasonCode: code,
}
export const okErrored: RegisteredProofScriptOutcome = {
  kind: 'errored',
  oracle: 'x',
  round: 1,
  errorClass: 'sandbox_timeout',
}
// @ts-expect-error an errored outcome without an errorClass is unrepresentable
export const classless: RegisteredProofScriptOutcome = { kind: 'errored', oracle: 'x', round: 1 }

// --- the union is closed and readonly: an exhaustive switch narrows to never; a 5th kind is rejected ---
export function receiptOf(o: RegisteredProofScriptOutcome): string | null {
  switch (o.kind) {
    case 'confirmed':
      return o.receiptId
    case 'rejected':
    case 'preflight_refused':
    case 'errored':
      return null
    default: {
      const exhaustive: never = o
      return exhaustive
    }
  }
}
// @ts-expect-error `receiptId` exists only on the confirmed arm
export const unnarrowedReceipt: string = outcome.receiptId
// @ts-expect-error the outcome union is closed: no fifth kind
export const fifthKind: RegisteredProofScriptOutcome = { kind: 'inconclusive', oracle: 'x' }
export function mutate(o: Extract<RegisteredProofScriptOutcome, { kind: 'confirmed' }>): void {
  // @ts-expect-error outcome arms are readonly
  o.receiptId = 'forged'
}
