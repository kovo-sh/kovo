// The OpenRouter sign-in whose page shows a code, for the setup harness: the real listener code in this process, against a stand-in that
// keeps the rules OpenRouter documents (https://openrouter.ai/docs/guides/overview/auth/oauth, read 2026-12-31): S256 only, a code works
// once and for 10 minutes, 400 for another method, 403 for a code that does not fit.
import { createHash, randomUUID } from 'node:crypto'
import {
  browserSignIn,
  runSignInListener,
  stopSignInListener,
} from '../../packages/cli/src/openrouter-signin.mjs'
import { createContext } from '../../packages/cli/src/util.mjs'

const CODE_LIVES_MS = 10 * 60_000
const pause = ms => new Promise(resolve => setTimeout(resolve, ms))

/** @param {() => number} now */
export function headlessOpenRouter(key, now) {
  const codes = new Map()
  /** Every body that was sent, and the status of every exchange. */
  const seen = { sent: [], exchanges: [] }
  const exchange = ({ code, code_verifier: verifier, code_challenge_method: method }) => {
    if (method !== 'S256') return 400
    const known = codes.get(code)
    const made = createHash('sha256').update(String(verifier)).digest('base64url')
    if (!known || known.challenge !== made || now() >= known.endsAt) return 403
    codes.delete(code)
    return 200
  }
  return {
    seen,
    /** The user says yes on the page at `link`. @returns {string} the code that it shows */
    approve(link) {
      const asked = new URL(link).searchParams
      const code = `code-${randomUUID()}`
      codes.set(code, { challenge: asked.get('code_challenge'), endsAt: now() + CODE_LIVES_MS })
      return code
    },
    request: async (url, { body } = {}) => {
      if (body !== undefined) seen.sent.push(body)
      if (!url.endsWith('/auth/keys')) return { status: 200, headers: {}, text: '{"data":{}}' }
      const status = exchange(JSON.parse(body))
      seen.exchanges.push(status)
      return { status, headers: {}, text: JSON.stringify(status === 200 ? { key } : { error: {} }) }
    },
  }
}

/** `h` with the real sign-in. Its listeners run here, one at a time, and keep the key until the harness's server saves it. */
export function withCodeSignIn(t, h, key = 'sk-or-v1-made-for-a-code') {
  let later = 0
  const now = () => Date.now() + later
  const openRouter = headlessOpenRouter(key, now)
  const listeners = { started: 0 }
  // Like a process that is gone: it never looks again.
  t.after(() => void (listeners.started += 1))
  h.setup.stopSignInListener = home => {
    listeners.started += 1
    stopSignInListener(home, { kill: () => {}, isAlive: () => true })
  }
  h.setup.browserSignIn = (ctx, home, options) =>
    browserSignIn(ctx, home, {
      ...options,
      spawnListener: (_ctx, config) => {
        const mine = (listeners.started += 1)
        const sleep = () => (mine === listeners.started ? pause(1) : new Promise(() => {}))
        const silent = { stdout: () => {}, stderr: () => {} }
        const listener = createContext({ env: {}, platform: 'linux', ...silent })
        Object.assign(listener, { request: openRouter.request, sleep, now })
        void runSignInListener(listener, { ...config, sink: 'stage' }, process.pid)
        return process.pid
      },
    })
  return {
    openRouter,
    listeners,
    /** The clock of OpenRouter and of the listener goes on. */
    wait: ms => void (later += ms),
    /** The process with the verifier is gone. */
    kill: () => void (listeners.started += 1),
  }
}
