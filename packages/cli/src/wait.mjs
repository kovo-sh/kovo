// `kovo wait`: for a coding agent that has given the user something to do. It ends as soon as it is the agent's turn again, with the
// answer of `kovo status`. It starts nothing and has no time limit of its own: it only looks at files that Kovo writes anyway.
import { startWait } from './agent-wait.mjs'
import { KEY_RECEIVED, keyTurn } from './model-key-state.mjs'
import { signInNow } from './openrouter-signin.mjs'
import { resolveHome } from './rpc.mjs'
import { onboardingCommand } from './setup-envelope.mjs'
import { personText } from './setup-person.mjs'
import { FINISH_MODEL_KEY, remediation } from './setup-recovery.mjs'
import { isPassed, loadSetupState } from './setup-state.mjs'
import { answerStatus } from './setup-status.mjs'
import { signInFailureMessage } from './signin-failure.mjs'
import { assertNever } from './util.mjs'

/** How often it looks. */
const LOOK_MS = 1_000

/**
 * @typedef {import('./model-key-state.mjs').KeyTurn} KeyTurn
 * @typedef {{ for: 'model_key', turn: Exclude<KeyTurn, { kind: 'waiting' }>, waited: boolean }} WaitEnd how a wait ended, by what it was
 *   for (`WaitedFor`). `waited`: false when there was nothing to wait for
 */

/** Wait while it is the user's turn with the model key. @param {string} home @param {() => void} onStart @returns {Promise<WaitEnd>} */
async function waitForKey(ctx, home, onStart) {
  let wait = null
  try {
    for (;;) {
      const turn = keyTurn(ctx, home, wait !== null)
      if (turn.kind !== 'waiting') {
        if (turn.kind === 'received' || turn.kind === 'saved') wait?.came()
        return { for: 'model_key', turn, waited: wait !== null }
      }
      if (wait === null) {
        wait = startWait(home, 'model_key')
        onStart()
      }
      await ctx.sleep(LOOK_MS)
    }
  } finally {
    wait?.end()
  }
}

/** What happened, in one sentence. @param {WaitEnd} end */
function saidOf({ turn, waited }) {
  switch (turn.kind) {
    case 'received':
      return KEY_RECEIVED
    case 'saved':
      return waited ? 'Your OpenRouter key is saved.' : 'There is nothing to wait for: your OpenRouter key is saved.'
    case 'failed':
      return signInFailureMessage(turn.failure)
    case 'nothing':
      return 'There is nothing to wait for: no OpenRouter key is asked for now.'
    default:
      return assertNever(turn, 'end of a wait')
  }
}

/** @param {object} overrides setup port overrides for hermetic tests */
export const cmdWait = (ctx, flags, overrides = {}) =>
  onboardingCommand(ctx, flags, 'wait', async emit => {
    const home = resolveHome(ctx)
    const end = await waitForKey(ctx, home, () => {
      if (!flags.json) ctx.err('Kovo waits for your OpenRouter key. Ctrl+C ends only this wait.')
    })
    const said = saidOf(end)
    // A sign-in after the key step has passed (an account without credit, a skipped key): a plain setup would not look for its key.
    const passed = isPassed(loadSetupState(home, ctx.now()).steps.model_key)
    const saved = end.turn.kind === 'saved' && signInNow(home, ctx.now())?.kind === 'saved'
    const redo = passed && (saved || end.turn.kind === 'failed')
    if (!flags.json) return emit('ok', personText(end.waited ? `${said} Next: ${redo ? FINISH_MODEL_KEY : 'kovo setup --json'}` : said))
    return answerStatus(ctx, flags, overrides, (status, message, data = {}, fixes = [], ...rest) => {
      const told = end.turn.kind === 'failed' ? message.includes(end.turn.failure.reason) : message.includes(said)
      const text = told ? message : `${said} ${message}`
      if (!redo) return emit(status, text, data, fixes, ...rest)
      const next = { kind: 'run', step: 'model_key', command: FINISH_MODEL_KEY }
      const steps = [remediation('Finish the key step', FINISH_MODEL_KEY), ...fixes.filter(fix => fix.command !== FINISH_MODEL_KEY)]
      return emit(status, text, { ...data, complete: false, next }, steps, ...rest)
    })
  })
