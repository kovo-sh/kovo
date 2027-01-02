/**
 * Rung-1 guard (<5s, $0, no network): the `undefined_global` preflight refusal fires only on a call every round run
 * reaches and whose `ReferenceError` fails the round. TP twins (code that may never run, or a throw a `.catch()` /
 * `catch` absorbs) are admitted with an advisory warning; clean twins (an unconditional uncaught call) stay refused.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'

const SEND = `await kovo.user('alice').fetch('/items')`

describe('undefined_global refuses only reached, uncaught calls', () => {
  it('admits a call that never runs or whose throw is swallowed', () => {
    for (const script of [
      `function unused() { process.nextTick(() => 1) }\n${SEND}`,
      `const later = () => new AbortController()\n${SEND}`,
      `if (false) performance.now()\n${SEND}`,
      `const r = ${SEND.slice(6)}\nconst t = r.status === 0 ? performance.now() : 0`,
      `${SEND}\nreturn\nprocess.nextTick(() => 1)`,
      `for (const x of []) new AbortController()\n${SEND}`,
      `await Promise.resolve().then(() => performance.now()).catch(() => null)\n${SEND}`,
      `await new Promise(r => process.nextTick(r)).catch(() => null)\n${SEND}`,
      `await (async () => { new AbortController() })().catch(() => null)\n${SEND}`,
      `try { await new Promise(r => process.nextTick(r)) } catch { console.log('none') }`,
    ]) {
      const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
      assert.equal(out.ok, true, `${script}\n${JSON.stringify(out.hardErrors)}`)
      assert.ok(
        out.warnings.some(w => /is not defined in the proof-script realm/.test(w.message)),
        script,
      )
    }
  })

  it('still refuses the unconditional uncaught twins', () => {
    for (const script of [
      `${SEND}\nawait new Promise(r => process.nextTick(r))`,
      `${SEND}\nawait (new Promise(r => { process.nextTick(r) }))`,
      `const t = (() => performance.now())()`,
      `await (async () => { new AbortController() })()`,
      `const r = ${SEND.slice(6)}\nif (r.status !== 200) throw new Error('setup')\nnew AbortController()`,
      `do { process.nextTick(() => 1) } while (false)`,
      `try { performance.now() } finally { console.log('done') }`,
    ]) {
      const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
      assert.deepEqual(
        out.hardErrors.map(e => e.kind),
        ['undefined_global'],
        script,
      )
    }
  })

  it('refuses an undefined global handed to the global fetch, and that fetch itself', () => {
    const script = `const r = ${SEND.slice(6)}\nawait kovo.probe(() => fetch(new Request('/x')))`
    const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
    assert.deepEqual(
      out.hardErrors.map(e => e.kind),
      ['undefined_global', 'ambient_fetch'],
    )
  })

  it('the standard timers are realm globals: no refusal and no advisory', () => {
    for (const script of [
      `${SEND}\nawait new Promise(r => setTimeout(r, 500))`,
      `const t = setTimeout(() => 1, 1)\nclearTimeout(t)\n${SEND}`,
    ]) {
      const out = checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())
      assert.deepEqual([out.hardErrors, out.warnings], [[], []], script)
    }
  })
})
