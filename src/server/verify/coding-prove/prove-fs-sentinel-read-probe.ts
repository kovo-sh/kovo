/**
 * Whether a round's probe aimed at the host's planted secret file as a read (`layer: verify`, pure over the recorded round):
 * its request names that file and carries no write nonce. A `file_boundary` write must send the nonce, so such a round that
 * also took `fsSnapshot` listings is still a read, and is told which read arm it lacks.
 */
import { posix } from 'node:path'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { nonAuthzMintLedgerOf } from './prove-host-mints-nonauthz.ts'
import type { RoundState } from './prove-round-state.ts'
import { soleArm } from './prove-sealed-round-facts.ts'

export function probeReadsFsSentinel(state: RoundState): boolean {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  const probe = soleArm(state, 'probe', 'variant')
  // A pre-planted read-only sentinel has no nonce and no drop dir to list, so its rounds are never writes.
  if (rec === undefined || rec.access !== 'planted' || probe === null) return false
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
