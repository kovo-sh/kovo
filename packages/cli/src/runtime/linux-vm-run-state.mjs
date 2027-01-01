// What a running Kovo VM is reached by: `vm.json` has its ssh port and the ports of this computer that QEMU forwards. Several commands
// publish ports at once (the dashboard, each lab), so whoever changes it reads it, asks QEMU and writes it in one turn.
import { join } from 'node:path'
import { takeTurn } from '../setup-lock.mjs'
import { readOrNull, writeWhole } from './linux-vm-disk.mjs'

/**
 * @typedef {import('./linux-vm.mjs').VmCtx} VmCtx
 * @typedef {import('./linux-vm.mjs').RunState} RunState
 * @typedef {import('./linux-vm-disk.mjs').VmPaths} VmPaths
 */

/** @param {VmCtx} ctx @param {VmPaths} p @returns {Promise<RunState | null>} null also when it is damaged */
export async function readRunState(ctx, p) {
  const text = await readOrNull(ctx, p.runState)
  try {
    return text === null ? null : JSON.parse(text)
  } catch (error) {
    ctx.log(`kovo vm: ${p.runState} is damaged: ${error}`)
    return null
  }
}

/** Only in {@link runStateTurn}. @param {VmCtx} ctx @param {VmPaths} p @param {RunState} state */
export const saveRunState = (ctx, p, state) => writeWhole(ctx, p.runState, `${JSON.stringify(state)}\n`, 0o600)

/**
 * Nobody else changes or removes `vm.json` during `work`. This is not the turn of a start or stop of the VM, which can take minutes: they
 * take this one too, inside their own, for the moment they write or remove the file. So `work` must not start or stop the VM.
 * @template R @param {VmCtx} ctx @param {VmPaths} p @param {() => Promise<R>} work @returns {Promise<R>}
 */
export async function runStateTurn(ctx, p, work) {
  const endTurn = await takeTurn(join(p.run, 'vm-state.lock'), ctx.sleep, () => {})
  try {
    return await work()
  } finally {
    endTurn()
  }
}
