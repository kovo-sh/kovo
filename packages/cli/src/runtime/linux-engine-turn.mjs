// The start lock of Kovo's own Docker on Linux: one command at a time starts, repairs or removes the engine.
import { takeTurn } from '../setup-lock.mjs'
import { longEngineWait } from './linux-engine.mjs'
import { linuxPaths } from './linux-host.mjs'
import { sayChanges, turnLine } from './stop-wait.mjs'

/** @typedef {import('./linux.mjs').RuntimeCtx} RuntimeCtx */

/** Take the start lock of the engine. @param {RuntimeCtx} ctx @returns {Promise<() => void>} ends the turn */
export function engineTurn(ctx) {
  const tell = sayChanges(ctx)
  let logged = false
  return takeTurn(linuxPaths(ctx.homedir).engineLock, ctx.sleep, async owner => {
    if (!logged) ctx.log('linux runtime: waiting for another start of the engine')
    logged = true
    // This very command asks from two places at once: there is no other one to name.
    if (owner.pid !== process.pid) tell(await turnLine(ctx, owner, "Kovo's Docker", await longEngineWait(ctx), ctx.now()))
  })
}
