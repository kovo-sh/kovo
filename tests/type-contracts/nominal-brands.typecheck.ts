/**
 * Council #31 self-falsifying compile-time negative suite (type-only; never executed, never a `node --test` file).
 *
 * Every `@ts-expect-error` below pins a type hole the nominal brands / discriminated unions closed. If a hole ever
 * reopens (a brand widens back to `string`, a union arm loses its payload discriminant, the sink accepts a
 * non-confirmed copy), the directive goes unused and `tsc` fails with TS2578. Each negative sits beside a positive
 * control proving the sanctioned minter / arm still type-checks, so the suite cannot pass vacuously.
 *
 * Checked by `tsconfig.json` (`tests/**`) and `tsconfig.strict.json` (`tests/type-contracts/**`). The
 * `@ts-expect-error` directive is allowed here only: `scripts/check-brand-casts.ts` never scans `tests/type-contracts`.
 */
import type {
  BlobRef,
  ExchangeId,
  KernelConfirmedVerdict,
  RedactedWireBody,
  RunId,
  ScopedRepoPath,
  ScopedScratchPath,
  SessionId,
} from '../../src/shared/brands.ts'
import type { EgressSanitizer } from '../../src/server/boundary/egress/sanitizer.ts'
import type {
  mintScopedRepoPath,
  mintScopedScratchPath,
} from '../../src/server/core/fs/scoped-path.ts'
import type {
  mintExchangeId,
  parseBlobRef,
  parseRunId,
  parseSessionId,
} from '../../src/server/core/ids/custody-ids.ts'
import type { redactWithMatcher } from '../../src/server/core/redact/redact-heuristic.ts'
import type { Verdict } from '../../src/server/kernel/spi.ts'
import type {
  CanonicalOperationKey,
  mintOperationKey,
} from '../../src/server/protocol/operation-key.ts'
import type { ConfirmedOutcome, FindingSink } from '../../src/server/verify/finding-sink.ts'
import type { ReceiptVerification } from '../../src/server/proof-receipt.ts'
import type {
  persistOobReceiptFinding,
  upsertBaselineFinding,
} from '../../src/server/verify/inline/exec-verify-finding-store.ts'

type Minted<F extends (...args: never[]) => unknown> = NonNullable<ReturnType<F>>

declare const rawString: string
declare const runId: Minted<typeof parseRunId>
declare const sessionId: Minted<typeof parseSessionId>
declare const blobRef: Minted<typeof parseBlobRef>
declare const exchangeId: ReturnType<typeof mintExchangeId>

// --- CanonicalOperationKey: only `mintOperationKey` produces one (never a raw key or a custody exchange id) ---
declare function requiresOperationKey(key: CanonicalOperationKey): void
declare const mintedKey: ReturnType<typeof mintOperationKey>
requiresOperationKey(mintedKey)
// @ts-expect-error raw `METHOD path#opId` string is not a minted CanonicalOperationKey
requiresOperationKey(rawString)
// @ts-expect-error ExchangeId is a custody id, never an operation identity
requiresOperationKey(exchangeId)
const exchangeAsId: ExchangeId = exchangeId
// @ts-expect-error a minted operation key is not an ExchangeId either
const opKeyAsExchange: ExchangeId = mintedKey

// --- Custody ids: pairwise non-assignable (argument swaps and set-kind mixups fail) ---
declare function deleteBlobIfUnreferenced(runId: RunId, blobId: BlobRef): void
declare function requiresRunSet(ids: ReadonlySet<RunId>): void
deleteBlobIfUnreferenced(runId, blobRef)
// @ts-expect-error swapped (BlobRef, RunId) arguments
deleteBlobIfUnreferenced(blobRef, runId)
// @ts-expect-error raw string is not a parsed RunId
deleteBlobIfUnreferenced(rawString, blobRef)
requiresRunSet(new Set([runId]))
// @ts-expect-error SessionId set passed where run liveness is required
requiresRunSet(new Set([sessionId]))
// @ts-expect-error raw string set passed where run liveness is required
requiresRunSet(new Set([rawString]))

// --- RedactedWireBody: Plane-2 text comes only from heuristic redaction (never raw or exact-only tool args) ---
declare function requiresRedactedWireBody(body: RedactedWireBody): void
declare const sanitizer: EgressSanitizer
declare const redacted: ReturnType<typeof redactWithMatcher>
requiresRedactedWireBody(redacted)
requiresRedactedWireBody(sanitizer.redactText(rawString, 'worker_rpc'))
// @ts-expect-error raw Plane-1 text never crosses a Plane-2 wire sink
requiresRedactedWireBody(rawString)
// @ts-expect-error `llm_tool_args` is exact-value redaction only, so it is not Plane-2 text
requiresRedactedWireBody(sanitizer.redactText(rawString, 'llm_tool_args'))

// --- ScopedRepoPath: only the filesystem jail mints it (never a raw or a scratch-jail path) ---
declare function requiresScopedRepoPath(path: ScopedRepoPath): void
declare const repoPath: Minted<typeof mintScopedRepoPath>
declare const scratchPath: Minted<typeof mintScopedScratchPath>
requiresScopedRepoPath(repoPath)
const repoAsScratch: ScopedScratchPath | ScopedRepoPath = scratchPath
// @ts-expect-error raw string path never reaches a repo-jailed reader
requiresScopedRepoPath(rawString)
// @ts-expect-error a scratch-jail path is not a repo-jail path
requiresScopedRepoPath(scratchPath)

// --- KernelConfirmedVerdict: a structurally forged `{ confirmed: true }` is never a kernel witness ---
declare function requiresKernelWitness(verdict: KernelConfirmedVerdict<Verdict>): void
declare const witness: KernelConfirmedVerdict<Verdict>
declare const plainVerdict: Verdict
requiresKernelWitness(witness)
const witnessConfirmed: true = witness.confirmed
// @ts-expect-error forged plain `{ confirmed: true }` object literal
requiresKernelWitness({ confirmed: true, reason: 'forged' })
// @ts-expect-error an unwitnessed kernel verdict (even if it happens to be confirmed)
requiresKernelWitness(plainVerdict)

// --- FindingSink.confirm: confirmed-only kernel copies (H2: the non-kernel outcome kinds are unrepresentable) ---
declare const sink: FindingSink
declare const kernelOutcome: Omit<Extract<ConfirmedOutcome, { kind: 'kernel' }>, 'findingId'>
sink.confirm(kernelOutcome)
// @ts-expect-error a non-confirmed finding copy belongs in verification_leads, never the sink
sink.confirm({ ...kernelOutcome, finding: { ...kernelOutcome.finding, status: 'candidate' } })
// @ts-expect-error H2: a matrix_tenancy outcome is not a kernel confirmation
sink.confirm({ ...kernelOutcome, kind: 'matrix_tenancy', findingId: 'matrix-id' })
// @ts-expect-error H2: a worker script_proof outcome is not a kernel confirmation
sink.confirm({ ...kernelOutcome, kind: 'script_proof', scriptSha256: 'ab'.repeat(32) })
// @ts-expect-error unknown outcome kinds are not persistable
sink.confirm({ ...kernelOutcome, kind: 'llm_claim' })

// --- H2: the late OOB promotion persists only the kernel facade's minted receipt witness ---
declare const persistOob: typeof persistOobReceiptFinding
declare const oobArgs: Parameters<typeof persistOobReceiptFinding>
declare const handBuiltVerification: ReceiptVerification
persistOob(...oobArgs)
// @ts-expect-error H2: a hand-built (unminted) receipt verification never reaches a confirmed OOB row
persistOob(oobArgs[0], oobArgs[1], { ...oobArgs[2], verification: handBuiltVerification })

// --- H2: a baseline evidence review is never a kernel confirmation ---
declare const saveBaseline: typeof upsertBaselineFinding
declare const baselineArgs: Parameters<typeof upsertBaselineFinding>
const [bStore, bRun, bAsset, bReview] = baselineArgs
saveBaseline(...baselineArgs)
// @ts-expect-error H2: a baseline row can never be written `confirmed`
saveBaseline(bStore, bRun, bAsset, bReview, 'confirmed', '', [])

export type NominalBrandControls = [
  typeof exchangeAsId,
  typeof opKeyAsExchange,
  typeof repoAsScratch,
  typeof witnessConfirmed,
]
