/** Host preparation of `signed_url_upload_policy` (`layer: verify`): sends nothing, its builder settles the recorded mint. */
import type { ArmPrepare, TranscriptRound } from '../oracle-module-contract.ts'

export const prepare: ArmPrepare<TranscriptRound> = async () => ({
  kind: 'ready',
  evidence: { kind: 'transcript' },
})
