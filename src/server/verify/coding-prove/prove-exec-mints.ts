/**
 * The round's evaluation challenges (`layer: verify`): what the broker's upload admission may see beside server-side
 * code, and their handles in a replayed wire body. Read off the round's own mint ledger, never off script text.
 */
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { RoundState } from './prove-round-state.ts'

type RoundMints = Pick<RoundState, 'mints'>
type MintKind = NonNullable<ReturnType<RoundState['mints']['get']>>['kind']

/** A value the target made, no host mint. It reads a plain string, so it compiles whether or not the ledger has the kind. */
const isChainValue = (kind: string): kind is 'chainValue' => kind === 'chainValue'

/**
 * Arithmetic expressions count with their host-replayed deletion twins, which keep the template's opening syntax. A
 * `boolean_arm` is no evaluation challenge, so it admits no upload, but a replay swaps it like one. `null`: neither.
 */
function execMintKindOf(kind: MintKind): RuntimeHostExecMint['mintKind'] | 'boolean_arm' | null {
  if (isChainValue(kind)) return null
  switch (kind) {
    case 'blindExecChallenge':
      return 'blind_exec'
    case 'mathChallenge':
    case 'mathTwin':
      return 'template_eval'
    case 'booleanTrue':
    case 'booleanFalse':
    case 'booleanOperandA':
    case 'booleanOperandEqual':
    case 'booleanOperandUnequal':
      return 'boolean_arm'
    // `booleanBase` and `timingDose` may be one digit: naming their handles again would hit other text of the body.
    case 'booleanBase':
    case 'timingDose':
    case 'mathBenign':
    case 'booleanPair':
    case 'booleanOperands':
    case 'oobCanary':
    case 'victimCanary':
    case 'mutationCanary':
    case 'fsSentinel':
    case 'fsSnapshot':
    case 'corsCanaryOrigin':
    case 'redirectCanary':
    case 'archiveEntryCanary':
    case 'browserExecNonce':
    case 'passwordCanary':
    case 'membershipDecoy':
    case 'stepUpFactor':
    case 'webhookKey':
    case 'webauthnKeypair':
      return null
    default:
      return assertNever(kind, 'MintKind')
  }
}

/** `execMints` of a hop's wire request: every challenge the round minted so far; absent when it minted none. */
export function execMintsWireOf(state: RoundMints): {
  readonly execMints?: readonly RuntimeHostExecMint[]
} {
  const execMints = [...state.mints.values()].flatMap(({ kind, plaintext }) => {
    const mintKind = execMintKindOf(kind)
    return mintKind === null || mintKind === 'boolean_arm' ? [] : [{ mintKind, text: plaintext }]
  })
  return execMints.length > 0 ? { execMints } : {}
}

/**
 * A recorded wire body holds the sent bytes, so its challenges and boolean arms are plaintext: put their handles back, so a replay can
 * swap one and the re-sent hop still counts as carrying it. The send substitutes the same bytes again.
 */
export function rehandleExecMints(
  state: RoundMints,
  usedHandles: readonly string[],
): (text: string) => string {
  const sent = usedHandles.flatMap(handle => {
    const mint = state.mints.get(handle)
    return mint && execMintKindOf(mint.kind) ? [{ handle, plaintext: mint.plaintext }] : []
  })
  return text => sent.reduce((t, m) => t.replaceAll(m.plaintext, m.handle), text)
}
