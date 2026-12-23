/**
 * PRG one-shot flash drain (`layer: verify`): the host's ONE bare owner `GET` that settles whether a read-mode PRG
 * (302 / 303) owner create's canary echo is stored state or one-shot session flash.
 *
 * A server-rendered create answers `POST -> 302 / 303`, and the first owner read after it may replay the submitted form
 * input from flash, as may any later page the kernel's `flashSlot` rule still holds pending. When every owner echo is
 * such a page, the host re-reads its exact URL as the same persona on its own session jar (no body, no script headers):
 * persisted state echoes again and anchors; a drained flash does not (fail closed, `0` FP). `write` / `delete` rounds
 * never send it: their kernels need pre-probe readbacks. The plan is pure ({@link prgFlashDrainOf}); it is bounded
 * structurally: once the re-read is recorded, no further drain is ever planned for that round.
 */
import type { TenancyCanaryInput } from '../../kernel/support/tenancy-types.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { isSeedVictimMint } from './prove-mint-formats.ts'
import { prgFlashDrainOf } from './prove-redirect-create.ts'
import type { RoundState } from './prove-round-state.ts'

/** Counter of the drain's one host-replayed owner `GET`. */
const PRG_FLASH_DRAIN_SENT_COUNTER = 'coding_prove.prg_flash_drain.sent'

/**
 * Sends the round's planned flash-drain `GET` (see the module doc), if any, recording it in the round before the caller
 * binds the owner mint over the transcript. A send failure propagates.
 */
export async function drainPrgFlash(
  core: ProveHostCore,
  state: RoundState,
  mode: TenancyCanaryInput['mode'],
): Promise<void> {
  const drain = prgFlashDrainOf(state.exchanges, state.canaries.filter(isSeedVictimMint), mode)
  if (drain === undefined) return
  await dispatchExchange(core, state, drain.persona, { method: 'GET', url: drain.url })
  core.onCounter?.(PRG_FLASH_DRAIN_SENT_COUNTER)
}
