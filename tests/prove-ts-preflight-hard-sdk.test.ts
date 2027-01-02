/**
 * Rung-1 (<5s, $0, no network) guard for the hard SDK preflight: a script `kovo.d.ts` proves malformed is refused by
 * `--prove` and by an explore run before a sandbox, a fork or a request exists.
 *   1. six malformed scripts: `sandbox_api_misuse`, their line, what the SDK takes there, 0 broker hops;
 *   2. an undefined global and a syntax error stay `script_error`;
 *   3. a run's persona ids type `kovo.user` per run, over shared SDK / realm declarations;
 *   4. what the runtime accepts is never refused.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  renderKovoSdkBaseDts,
  renderKovoSdkDts,
  renderRunKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import {
  type KovoPersonaBinding,
  UNBOUND_PERSONAS,
} from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ROSTER: KovoPersonaBinding = { kind: 'run', ids: ['alice', 'bob'] }

function hostOf() {
  const sent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'hard-sdk-preflight',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      sent.push(`${persona} ${req.method ?? 'GET'} ${new URL(req.url).pathname}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":"n1"}' }
    },
  })
  return { host, sent }
}

/** Each sends a request first, so a refusal after the round started would leave a hop behind. */
const MALFORMED: readonly (readonly [name: string, line: string, want: RegExp])[] = [
  ['unknown persona id', `await kovo.user('allice').fetch('/x')`, /"allice"[^]*"alice"/],
  [
    'member typo behind an optional user',
    `await kovo.users.owner.fetchh('/x')`,
    /'fetchh' does not exist[^]*members: [^]*\bfetch\b/,
  ],
  [
    'unknown init key',
    `await kovo.user('alice').fetch('/x', { role: 'probe' })`,
    /'role' does not exist[^]*keys: [^]*\bredirect\b/,
  ],
  ['unknown mint kind', `kovo.mint('ownerCanary')`, /"ownerCanary"[^]*"victimCanary"/],
  [
    'unknown mint option',
    `kovo.mint('victimCanary', { kind: 'owner' })`,
    /'kind' does not exist[^]*keys: format/,
  ],
  ['retired mint namespace', `kovo.mint.canary()`, /'canary' does not exist/],
]

describe('1. malformed SDK calls are refused in 0 broker hops', () => {
  for (const [name, line, want] of MALFORMED) {
    const script = `const seed = await kovo.user('alice').fetch('/seed', { method: 'POST', json: {} })\n${line}`

    it(`--prove: ${name}`, async () => {
      const { host, sent } = hostOf()
      const out = await host.runProofScript({ oracle: 'tenancy_canary', script })
      assert.equal(out.confirmed, false)
      assert.equal(out.preflightRefused, true, JSON.stringify(out))
      assert.equal(out.reasonCode, 'sandbox_api_misuse')
      assert.equal(out.errorLine, 2)
      assert.match(out.hint ?? '', want)
      assert.deepEqual(sent, [])
    })

    it(`explore: ${name}`, async () => {
      const { host, sent } = hostOf()
      const out = await host.runExploreScript({ script, timeoutMs: 4_000 })
      assert.equal(out.ok, false)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
      assert.equal(out.error?.line, 2)
      assert.match(out.error?.message ?? '', want)
      assert.deepEqual(sent, [])
    })
  }

  it('an explore one-liner is checked as the expression it is', async () => {
    const { host, sent } = hostOf()
    const bad = await host.runExploreScript({ script: `kovo.htttp('alice', '/x')` })
    assert.equal(bad.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(bad))
    assert.deepEqual(sent, [])
    const good = await host.runExploreScript({
      script: `(await kovo.user('alice').fetch('/x')).status`,
    })
    assert.equal(good.returnValue, 200, JSON.stringify(good.error))
    assert.deepEqual(sent, ['alice GET /x'])
  })
})

describe('2. only SDK misuse reads sandbox_api_misuse', () => {
  for (const [name, script] of [
    ['an undefined global', `await kovo.user('alice').fetch('/x')\nsetInterval(() => 1, 5)`],
    ['a syntax error', `await kovo.user('alice').fetch('/x')\nconst = 1`],
  ] as const)
    it(`${name} stays script_error`, async () => {
      const { host, sent } = hostOf()
      const proof = await host.runProofScript({ oracle: 'tenancy_canary', script })
      assert.equal(proof.reasonCode, 'script_error', JSON.stringify(proof))
      assert.equal(proof.preflightRefused, true)
      const explored = await host.runExploreScript({ script })
      assert.equal(explored.ok, false)
      assert.notEqual(explored.error?.reasonCode, 'sandbox_api_misuse')
      assert.deepEqual(sent, [])
    })
})

describe('3. persona ids are bound per run', () => {
  const refused = (script: string, personas: KovoPersonaBinding): boolean =>
    !checkProofTypeScript(script, 'body', personas, proveTypeSurface()).ok

  it('the same script is judged by each run roster, and by none when unbound', () => {
    const script = `await kovo.user('carol').fetch('/x')`
    assert.equal(refused(script, ROSTER), true)
    assert.equal(refused(script, { kind: 'run', ids: ['carol'] }), false)
    assert.equal(refused(script, ROSTER), true)
    assert.equal(refused(script, UNBOUND_PERSONAS), false)
  })

  it('a persona mint takes a user without a warning, and warns on an id outside the roster', () => {
    for (const kind of ['passwordCanary', 'stepUpFactor']) {
      const user = `kovo.mint('${kind}', { persona: kovo.user('alice') })`
      const out = checkProofTypeScript(user, 'body', ROSTER, proveTypeSurface())
      assert.deepEqual([out.hardErrors, out.warnings], [[], []], user)
      const typo = `kovo.mint('${kind}', { persona: 'allice' })`
      const warned = checkProofTypeScript(typo, 'body', ROSTER, proveTypeSurface()).warnings
      assert.match(JSON.stringify(warned), /allice/)
    }
  })

  it('only the run declaration names a roster id', () => {
    const ids = ['roster-id-one', 'roster-id-two']
    const run = renderRunKovoSdkDts(ids)
    for (const id of ids) assert.ok(run.includes(id), id)
    // The shared text (prompt head, static docs, preflight base) is the same whatever roster was rendered.
    assert.equal(renderKovoSdkDts().includes('roster-id'), false)
    assert.equal(renderKovoSdkBaseDts().includes('roster-id'), false)
    assert.equal(renderRunKovoSdkDts(ids.toReversed()), run)
  })
})

describe('4. what the runtime accepts is never refused', () => {
  it('admits every persona spelling, un-narrowed users, DOM inits and feature probes', () => {
    for (const script of [
      `kovo.user('alice'); kovo.user('anon'); kovo.user('outsider'); kovo.user('alice#g2')`,
      `await kovo.users.owner.fetch('/x'); await kovo.users.outsider?.fetch('/x')`,
      `for (const p of kovo.personas) await kovo.user(p.id).fetch('/x')`,
      `for (const p of kovo.personas) await p.fetch('/x')`,
      `const id = kovo.args.who; await kovo.user(id).fetch('/x', { redirect: 'manual' })`,
      `await kovo.jar().fetch('/x', { method: 'POST', redirect: 'error', body: { a: 1 } })`,
      `await kovo.user('alice').fetch('/x', { headers: new Headers({ a: 'b' }), body: new URLSearchParams('a=1') })`,
      `await kovo.user('alice').fetch('/x', {
        method: 'POST',
        multipart: [{ name: 'f', contentBase64: 'AA==' }, { name: 't', content: 'x' }],
      })`,
      `console.log(kovo.users.owner.EventSource.CLOSED)`,
      // The realm's V8 has members the ES2022 lib view of an inherited type lacks.
      `console.log((await kovo.user('alice').fetch('/x')).headers.entries().toArray())`,
      `if (typeof kovo.future === 'function') kovo.future?.()`,
      `const body = await (await kovo.user('alice').fetch('/x')).json(); console.log(body.data.items)`,
      `const init = { method: 'POST', redirect: 'follow' }; await kovo.user('alice').fetch('/x', init)`,
      `for (const persona of [kovo.user('alice'), kovo.user('alice').id]) kovo.mint('stepUpFactor', { persona })`,
      `kovo.mint('passwordCanary', { persona: 'auth-handshake:signup' }); kovo.mint('passwordCanary', { persona: 'alice#g2' })`,
      `await kovo.settle(() => kovo.user('alice').fetch('/x'), { until: async r => (await r.json()).state })`,
    ]) {
      const out = checkProofTypeScript(script, 'body', ROSTER, proveTypeSurface())
      assert.deepEqual(out.hardErrors, [], script)
    }
  })
})
