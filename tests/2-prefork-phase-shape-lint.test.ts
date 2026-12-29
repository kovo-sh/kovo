/**
 * Rung-1 guard for the phase-shape preflight: a second `kovo.probe`, a second unnamed `kovo.control` or an unnamed
 * control after the probe is refused with its correction before a fork is checked out or a request is sent, and a script
 * whose blocks only may collide (branches, loops, helpers, caught or named blocks) is never refused.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, independentForks } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const READ = "() => kovo.users.anon.fetch('/x')"
const PROBE = `await kovo.probe(${READ})`
const CONTROL = `await kovo.control(${READ})`

const check = (script: string) =>
  checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())

/** A live target and a fork pool that record every use. */
async function labOf(t: TestContext) {
  const requests: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    requests.push(`${req.method} ${req.url}`)
    res.setHeader('content-type', 'application/json').end('{}')
  })
  const checkouts: string[] = []
  const lab: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      checkouts.push('fork')
      throw new Error('fork checked out')
    }),
  }
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-token-1' } },
    },
    forkUniverse: boundForkUniverse(lab),
  })
  t.after(() => rt.dispose())
  return { rt, requests, checkouts }
}

const REFUSED: readonly {
  readonly name: string
  readonly script: string
  readonly line: number
  readonly says: RegExp
}[] = [
  {
    name: 'a second kovo.probe',
    script: `${PROBE}\n${PROBE}`,
    line: 2,
    says: /kovo\.probe: a script proves one probe: call kovo\.probe once .*single kovo\.probe\(fn\)/,
  },
  {
    name: 'a second unnamed kovo.control',
    script: `${CONTROL}\n${CONTROL}\n${PROBE}`,
    line: 2,
    says: /kovo\.control: the unnamed control already ran: .*kovo\.control\('baseline', fn\)/,
  },
  {
    name: 'an unnamed kovo.control after kovo.probe',
    script: `${PROBE}\n${CONTROL}`,
    line: 2,
    says: /kovo\.control: ran after kovo\.probe: .*above kovo\.probe.*\{ observe \}/,
  },
  {
    name: 'a witness carrying an oracle param',
    script: `${CONTROL}\nawait kovo.probe(${READ}, { witness: { kind: 'handle_squat', handle: 'x' } })`,
    line: 2,
    says: /witness\.handle is not a witness field: .*params: \{ <name>: <value> \}/,
  },
  {
    name: 'a named control whose readback arm is no function',
    script: `await kovo.control('baseline', ${READ}, { observe: '/x' })\n${PROBE}`,
    line: 1,
    says: /kovo\.control: observe must be a function/,
  },
]
const only = (script: string) => check(script).hardErrors.map(e => [e.kind, e.at.line])

describe('a phase order every round refuses is refused before a fork', () => {
  for (const { name, script, line, says } of REFUSED)
    it(name, async t => {
      const { rt, requests, checkouts } = await labOf(t)
      const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
      const dump = JSON.stringify(out)
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'sandbox_api_misuse'], dump)
      assert.equal(out.preflightRefused, true, dump)
      assert.equal(out.errorLine, line, dump)
      assert.match(out.hint ?? '', says)
      assert.doesNotMatch(dump, /TS0/)
      assert.deepEqual([checkouts, requests], [[], []])
    })

  it('an admitted script does reach the fork pool of the same lab', async t => {
    const { rt, checkouts } = await labOf(t)
    const script = `${CONTROL}\n${PROBE}`
    const out = await rt.kernel.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    assert.notEqual(out.preflightRefused, true, JSON.stringify(out))
    assert.ok(checkouts.length > 0, JSON.stringify(out))
  })

  it('reads the result bindings, a named callback, other statements between and a nested block', () => {
    for (const script of [
      `const a = await kovo.probe(${READ})\nconst b = (await kovo.probe(${READ})).probe`,
      `const read = ${READ}; await kovo.control(read)\nawait kovo.control(read, { observe: read })`,
      `${PROBE}; if (kovo.round === 1) console.log('x'); await kovo.control('recheck', ${READ})\n${PROBE}`,
      `{ ${PROBE}\n${PROBE} }`,
      `await (async () => { ${PROBE}\n${PROBE} })()`,
    ])
      assert.deepEqual(only(script), [['phase_shape', 2]], script)
  })

  it('names every refused call once', () => {
    assert.deepEqual(only(`${CONTROL}\n${PROBE}\n${PROBE}\n${CONTROL}`), [
      ['phase_shape', 3],
      ['phase_shape', 4],
    ])
  })
})

describe('blocks that only may collide are never refused', () => {
  const VALID: readonly (readonly [name: string, script: string])[] = [
    ['setup, control, probe', `await kovo.setup(() => 1)\n${CONTROL}\n${PROBE}`],
    ['if / else probes', `if (kovo.round === 1) { ${PROBE} } else { ${PROBE} }`],
    ['if / else without braces', `if (kovo.round === 1) ${PROBE}\nelse ${PROBE}`],
    ['a conditional expression', `kovo.round === 1 ? ${PROBE} : ${PROBE}`],
    ['a branch, then a probe', `if (kovo.args.x) { ${PROBE} }\n${PROBE}`],
    ['an early return between', `if (kovo.args.x) { ${PROBE}; return }\n${PROBE}`],
    ['a return on some paths', `${PROBE}\nif (kovo.args.x) return\n${PROBE}`],
    [
      'switch cases',
      `switch (kovo.args.x) { case 1: ${PROBE}; break; case 2: ${PROBE}; break; default: ${PROBE} }`,
    ],
    [
      'helpers, one of them called',
      `const a = async () => { ${PROBE} }\nconst b = async () => { ${PROBE} }\nawait (kovo.args.x ? a() : b())`,
    ],
    ['a helper nothing calls', `async function twice() { ${PROBE}\n${PROBE} }\n${PROBE}`],
    ['a loop body', `for (const x of [1]) { ${CONTROL} }\n${PROBE}`],
    ['a loop that breaks between', `for (const x of [1, 2]) { ${PROBE}\nbreak\n${PROBE} }`],
    [
      'distinct named controls',
      `await kovo.control('beforeRead', ${READ})\nawait kovo.control('baseline', ${READ})\n${PROBE}`,
    ],
    [
      'a repeated named control beside the unnamed one',
      `${CONTROL}\nawait kovo.control('baseline', ${READ})\nawait kovo.control('baseline', ${READ})\n${PROBE}`,
    ],
    ['a named control after the probe', `${PROBE}\nawait kovo.control('afterRead', ${READ})`],
    [
      'a control whose slot is a variable',
      `const slot = kovo.args.slot; await kovo.control(slot, ${READ})\nawait kovo.control(slot, ${READ})\n${PROBE}`,
    ],
    ['a caught second probe', `${PROBE}\ntry { ${PROBE} } catch {}`],
    ['a second probe whose rejection is handled', `${PROBE}\n${PROBE}.catch(() => null)`],
    [
      'a first probe refused, caught and corrected',
      `try { await kovo.probe(kovo.args.x) } catch {}\n${PROBE}`,
    ],
    ['a local object named kovo', `{ const kovo = { probe: async (f) => f }\n${PROBE}\n${PROBE} }`],
  ]
  for (const [name, script] of VALID)
    it(name, () => {
      assert.deepEqual(check(script).hardErrors, [], script)
    })
})
