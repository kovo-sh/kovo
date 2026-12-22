/**
 * PRG one-shot flash drain (`layer: verify`): the host's ONE bare owner `GET` that settles whether a PRG (302 / 303)
 * owner create's only canary echo is stored state or a failed create's one-shot session flash.
 *
 * A server-rendered create answers `POST -> 302 / 303`, and the first owner read after it may replay the submitted form
 * input from flash, so that hop never binds alone (`redirectCreatedSetupOf`). When that first read is the round's
 * only echo, the host re-reads exactly its URL as the same persona on its own session jar (no body, no script headers):
 * persisted state echoes again and the setup binds on the untouched `provingReadbackOf` rule; a drained flash does not,
 * and the round stays unbound (fail closed, `0` FP). The plan is pure ({@link prgFlashDrainOf}); it is bounded
 * structurally: once the re-read is recorded, no further drain is ever planned for that round.
 */
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { isSeedVictimMint } from './prove-mint-formats.ts'
import { prgFlashDrainOf } from './prove-redirect-create.ts'
import type { RoundState } from './prove-round-state.ts'

/** Counter of the drain's one host-replayed owner `GET`. */
const PRG_FLASH_DRAIN_SENT_COUNTER = 'coding_prove.prg_flash_drain.sent'

/**
 * Sends the round's planned flash-drain `GET` (see the module doc), recording it in the round. `true` when one was
 * sent (the caller re-binds the owner mint over the grown transcript), else `false`. A send failure propagates.
 */
export async function drainPrgFlash(core: ProveHostCore, state: RoundState): Promise<boolean> {
  const drain = prgFlashDrainOf(state.exchanges, state.canaries.filter(isSeedVictimMint))
  if (drain === undefined) return false
  await dispatchExchange(core, state, drain.persona, { method: 'GET', url: drain.url })
  core.onCounter?.(PRG_FLASH_DRAIN_SENT_COUNTER)
  return true
}
