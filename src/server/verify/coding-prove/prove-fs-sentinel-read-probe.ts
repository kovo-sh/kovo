/**
 * Whether a round's probe aimed at the host's planted secret file as a read (`layer: verify`, pure over the recorded round):
 * its request names that file and carries no write nonce. A `file_boundary` write must send the nonce, so such a round that
 * also took `fsSnapshot` listings is still a read, and is told which read arm it lacks.
 */
import { posix } from 'node:path'
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { roundMintKindsOf, soleArm } from './prove-sealed-round-facts.ts'

export function probeReadsFsSentinel(state: RoundState): boolean {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  const probe = soleArm(state, 'probe', 'variant')
  // A pre-planted read-only sentinel has no nonce and no drop dir to list, so its rounds are never writes.
  if (rec === undefined || rec.place.kind === 'pre_planted' || probe === null) return false
  // A byte body may hold the nonce where no text scan sees it (an archive entry): never called a read.
  if (probe.wireRequestBody !== undefined) return false
  const sent = [
    probe.rawRequestUrl,
    probe.rawRequestBody ?? '',
    ...Object.values(probe.rawRequestHeaders),
  ].join('\n')
  // The file's own name is a host draw, so it identifies `s.path` under any `../` prefix or separator encoding.
  return carriesCanaryBytes(sent, posix.basename(rec.path)) && !carriesCanaryBytes(sent, rec.nonce)
}

const isSentinelAlone = (mintKinds: Iterable<string>): boolean =>
  [...mintKinds].every(kind => kind === 'fsSentinel')

/**
 * Whether the round can only settle as a read of a sentinel it already minted: the mode it was called for (the route's
 * default when it names none) requires the `fsSentinel` mint alone, as its route row declares (a write mode requires
 * listings too); a call that names no oracle minted nothing else. Any other oracle, mode or mint reads `false`.
 */
export function settlesSentinelRead(
  state: RoundState,
  { oracle, mode }: Partial<Pick<ProofScriptInput, 'oracle' | 'mode'>>,
): boolean {
  if (oracle === undefined || nonAuthzMintLedgerOf(state).fsSentinels.length === 0) return false
  if (isUniversalProveOracle(oracle)) return isSentinelAlone(roundMintKindsOf(state))
  const route = resolveOracleRoute(oracle)
  const called = route?.dialects.find(d => d.mode === (mode ?? route.defaultMode))
  return called !== undefined && called.mintKinds.length > 0 && isSentinelAlone(called.mintKinds)
}
