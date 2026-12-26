/**
 * The round's evaluation challenges (`layer: verify`): what the broker's upload admission may see beside server-side
 * code, and their handles in a replayed wire body. Read off the round's own mint ledger, never off script text.
 */
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { RoundState } from './prove-round-state.ts'

type RoundMints = Pick<RoundState, 'mints'>
type MintKind = NonNullable<ReturnType<RoundState['mints']['get']>>['kind']

/** Arithmetic expressions count with their host-replayed deletion twins, which keep the template's opening syntax. */
function execMintKindOf(kind: MintKind | undefined): RuntimeHostExecMint['mintKind'] | null {
  switch (kind) {
    case 'blindExecChallenge':
      return 'blind_exec'
    case 'mathChallenge':
    case 'mathTwin':
      return 'template_eval'
    default:
      return null
  }
}

/** `execMints` of a hop's wire request: every challenge the round minted so far; absent when it minted none. */
export function execMintsWireOf(state: RoundMints): {
  readonly execMints?: readonly RuntimeHostExecMint[]
} {
  const execMints = [...state.mints.values()].flatMap(({ kind, plaintext }) => {
    const mintKind = execMintKindOf(kind)
    return mintKind ? [{ mintKind, text: plaintext }] : []
  })
  return execMints.length > 0 ? { execMints } : {}
}

/**
 * A recorded wire body holds the sent bytes, so its challenges are plaintext: put their handles back, so a replay can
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
