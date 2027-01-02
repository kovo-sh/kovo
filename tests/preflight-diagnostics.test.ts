/**
 * Rung-1 guard (<5s, $0, no network) for what the `--prove` / explore preflight says and refuses:
 *   1. a script that can only fail (a member a response lacks under `?.` / `typeof`, the global `fetch`, an unexpanded
 *      shell `$(cat <file>)`) is refused with 0 requests and its repair, and the look-alikes that run are admitted;
 *   2. a malformed block option is never called a block-order mistake, and both sides word the order alike;
 *   3. every code form a repair hint teaches compiles, and no hint names a deleted member or an argument index;
 *   4. a cross-site page alone explores, and inside `kovo.probe` it proves;
 *   5. the self-grant and CSRF route examples read no possibly-missing value and no undefined name.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  strayKovoRunFlagReason,
  UNIVERSAL_PROVE_ORACLE,
} from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { classifyUnifiedKovoRun } from '../src/server/verify/coding-prove/kovo-run-unified-route.ts'
import { GENERATED_ROUTE_SPECS } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  AFTER_PROBE,
  ONE_CONTROL,
  ONE_PROBE,
} from '../src/server/verify/coding-prove/prove-sdk-misuse-hints.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const check = (script: string) =>
  checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface())

function hostOf() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'p2-preflight-diagnostics',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      sent.push(req.url)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":"n1"}' }
    },
  })
  return { host, sent }
}

const READ = `const r = await kovo.user('alice').fetch('/x')`

/** Each but the last sends a request first, so a refusal after the round started would leave it behind. */
const REFUSED: readonly (readonly [name: string, script: string, code: string, says: RegExp])[] = [
  [
    'r.data?.id',
    `${READ}\nreturn [r.data?.id]`,
    'sandbox_api_misuse',
    /\(await r\.json\(\)\)\.data/,
  ],
  ['typeof r.data', `${READ}\nreturn typeof r.data`, 'sandbox_api_misuse', /'data' in r/],
  [
    'the global fetch',
    `${READ}\nawait fetch('/y')`,
    'sandbox_api_misuse',
    /await kovo\.user\(id\)\.fetch\(url\)/,
  ],
  [
    'the global fetch inside the probe',
    `${READ}\nawait kovo.probe(() => fetch('/y'))`,
    'sandbox_api_misuse',
    /await kovo\.user\(id\)\.fetch\(url\)/,
  ],
  ['$(cat) as code', `${READ}\nconst t = $(cat /tmp/t)`, 'script_error', /--args "\$\(cat /],
  [
    '$(cat) that is no JavaScript',
    `${READ}\nconst t = $(cat t.json)`,
    'script_error',
    /--args "\$/,
  ],
  [
    '$(cat) of a worker file in a string',
    `await kovo.user('alice').fetch('/x', { json: { t: '$(cat /kovo-scratch/t)' } })`,
    'script_error',
    /--args "\$\(cat /,
  ],
]

describe('1. a script that can only fail is refused before any request', () => {
  for (const [name, script, code, says] of REFUSED)
    it(name, async () => {
      const { host, sent } = hostOf()
      const proof = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
      assert.equal(proof.preflightRefused, true, JSON.stringify(proof))
      assert.equal(proof.reasonCode, code)
      assert.match(proof.hint ?? '', says)
      const explored = await host.runExploreScript({ script, timeoutMs: 4_000 })
      assert.equal(explored.ok, false)
      assert.match(explored.error?.message ?? '', says)
      assert.deepEqual(sent, [])
    })

  it('admits what runs: feature probes, a presence test, a local fetch, a payload for the target', async () => {
    const { host, sent } = hostOf()
    for (const script of [
      `return [typeof kovo.future, kovo.experimental?.value]`,
      `${READ}\nreturn 'data' in r`,
      `const fetch = url => kovo.user('alice').fetch(url)\nreturn (await fetch('/x')).status`,
      `return typeof fetch`,
      `return (await kovo.user('alice').fetch('/x', { query: { host: 'a;$(cat /etc/hostname)' } })).status`,
    ]) {
      const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
      assert.equal(out.ok, true, `${script}\n${JSON.stringify(out.error)}`)
    }
    assert.equal(sent.length, 3)
  })

  it('leaves a global fetch that may never run, or whose throw is caught, to the round', () => {
    for (const script of [
      `if (kovo.args.x) await fetch('/x')`,
      `try { await fetch('/x') } catch {}`,
      `const later = () => fetch('/x')`,
    ])
      assert.deepEqual(check(script).hardErrors, [], script)
  })
})

describe('2. a phase refusal names the real fault', () => {
  const SEND = `() => kovo.user('alice').fetch('/x')`
  const hintOf = async (script: string): Promise<string> => {
    const { host, sent } = hostOf()
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.deepEqual(sent, [])
    return out.hint ?? ''
  }

  it('an option mistake is no order mistake', async () => {
    const hint = await hintOf(`await kovo.probe(${SEND}, { observe: '/x' })`)
    assert.match(hint, /fix the block options, then re-run kovo-run\b(?! --prove)/)
    assert.match(hint, /kovo\.control\(fn, \{ observe\? \}\)/)
    assert.doesNotMatch(hint, /block order/)
  })

  it('an order mistake is no option mistake', async () => {
    const hint = await hintOf(`await kovo.probe(${SEND})\nawait kovo.control(${SEND})`)
    assert.match(hint, /fix the block order/)
    assert.doesNotMatch(hint, /block options/)
  })

  it('the lint says what the blocks say', () => {
    const [probe, control] = [`await kovo.probe(${SEND})`, `await kovo.control(${SEND})`]
    for (const [script, says] of [
      [`${probe}\n${probe}`, ONE_PROBE],
      [`${control}\n${control}`, ONE_CONTROL],
      [`${probe}\n${control}`, AFTER_PROBE],
    ] as const)
      assert.ok(check(script).hardErrors[0]?.message.includes(says), says)
  })
})

/** What the code forms of the hints leave to the script. */
const GIVEN = `const owner = kovo.user('alice'), id = 'alice', url = '/x'
const fn = () => owner.fetch(url)
const r = await owner.fetch(url);
`

/** One misuse per repair hint, with the code the hint tells the worker to write instead. */
const HINTS: readonly (readonly [id: string, misuse: string, teaches: readonly string[]])[] = [
  ['A1 response member', `r.data?.id`, [`(await r.json()).data`, `'data' in r`]],
  ['A2 global fetch', `await fetch(url)`, [`await kovo.user(id).fetch(url)`]],
  ['A3 shell text', `$(cat /tmp/t)`, [`kovo.args`]],
  ['A4 users slot', `kovo.users.get(id)`, [`kovo.user("<id>")`, `kovo.users.all`]],
  ['A5 hypothesis key', `await kovo.probe(fn, { hypothesis: 'x' })`, []],
  [
    'A6 control option',
    `await kovo.control(fn, { after: fn })`,
    [`await kovo.control(fn, { observe: () => owner.fetch(url) })`],
  ],
  [
    'A7 probe result',
    `(await kovo.probe(fn)).status`,
    [`const { probe } = await kovo.probe(fn); probe.status; await probe.json()`],
  ],
  [
    'A8 second control',
    `await kovo.control(fn)\nawait kovo.control(fn)`,
    [`kovo.control(fn)`, `kovo.control('baseline', fn)`],
  ],
  [
    'A9 control after the probe',
    `await kovo.probe(fn)\nawait kovo.control(fn)`,
    [`kovo.control('afterRead', fn)`],
  ],
]

describe('3. every repair hint teaches code that compiles', () => {
  for (const [id, misuse, teaches] of HINTS)
    it(id, () => {
      const [first] = check(`${GIVEN}${misuse}`).hardErrors
      assert.ok(first, 'the misuse is refused')
      assert.doesNotMatch(first.message, /args\[\d\]|kovo\.(browser|http|prove)\b|kovo-run --prove/)
      for (const code of teaches) {
        assert.ok(first.message.includes(code), `${code}\n${first.message}`)
        const { hardErrors, warnings } = check(`${GIVEN}${code}`)
        assert.deepEqual([hardErrors, warnings], [[], []], code)
      }
    })

  it('no repair names a host port or a verdict format the worker never sees', async () => {
    const { host } = hostOf()
    const { hint } = await host.runProofScript({
      oracle: 'cross_tenant_read',
      mode: 'nope',
      script: '1',
    })
    assert.match(hint ?? '', /kovo-run --oracle cross_tenant_read --mode /)
    assert.doesNotMatch(hint ?? '', /listOracles|kovo-run --prove/)
    assert.doesNotMatch(strayKovoRunFlagReason('json', 'prove'), /JSON/)
  })
})

describe('4. kovo.crossSite() proves; its one-call transports prove only inside a proof block', () => {
  const SUBMIT = `kovo.crossSite.submitForm(kovo.users.owner, { action: '/x', fields: {} })`
  const WS = `kovo.crossSite.ws(kovo.users.owner, '/live')`

  it('a transport alone explores', () => {
    for (const script of [`await ${SUBMIT}`, `await ${WS}`])
      assert.equal(classifyUnifiedKovoRun({}, script), 'explore', script)
  })

  it('a direct kovo.crossSite() call proves', () =>
    assert.equal(classifyUnifiedKovoRun({}, `const xs = await kovo.crossSite()`), 'prove_inline'))

  it('a transport inside kovo.probe proves', () =>
    assert.equal(classifyUnifiedKovoRun({}, `await kovo.probe(() => ${SUBMIT})`), 'prove_inline'))
})

describe('5. the route examples are type-clean', () => {
  /** A possibly null / undefined value, or a name nothing defines. */
  const UNSOUND: ReadonlySet<number> = new Set([18047, 18048, 2304, 2552])
  /** The two users every example's persona preamble binds. */
  const BOUND = `const a = kovo.user('alice'), b = kovo.user('bob')\n`
  for (const [oracle, mode] of [
    ['intra_tenant_rbac', 'self_role_grant'],
    ['csrf_bypass', 'csrf_bypass'],
  ] as const)
    it(`${oracle}/${mode}`, () => {
      const row = GENERATED_ROUTE_SPECS[oracle].modes.find(m => m.spec.includes(mode))
      assert.ok(row)
      const { ok, warnings } = check(BOUND + row.ex)
      assert.equal(ok, true)
      assert.deepEqual(
        warnings.filter(w => UNSOUND.has(w.code)),
        [],
      )
    })
})
