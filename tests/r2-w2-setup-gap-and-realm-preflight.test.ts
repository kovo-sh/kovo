/**
 * Rung-1 guard (<5s, $0, no network) for pre-kernel setup gaps and the realm-exact preflight:
 *   1. every pre-kernel `glue` host code reads `host_unarmed`, never a kernel verdict that wins attribution;
 *   2. an unset path id reaches the wire like any `fetch()` URL, and the trace records both the setup and that request;
 *   3. the documented canary widths are the widths a real round sends;
 *   4. a bare `kovo.mint()` is refused before any send;
 *   5. the preflight's globals are exactly the sandbox realm's, and a call of any other name is refused before any send.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'
import {
  isVerdictBearingReject,
  proveGapKindOf,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { checkProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-check.ts'
import { proveTypeSurface } from '../src/server/verify/coding-prove/prove-type-surface.ts'
import { HOST_REJECT_CODES } from '../src/server/verify/leads/reject-codes/host.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

type Reply = readonly [status: number, body: unknown]

function hostOf(reply: (method: string, path: string) => Reply = () => [200, {}]) {
  const sent: { readonly method: string; readonly path: string; readonly body: string }[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'r2-w2-setup-gap',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      const path = new URL(req.url).pathname
      const method = req.method ?? 'GET'
      sent.push({ method, path, body: req.body ?? '' })
      const [status, body] = reply(method, path)
      return {
        status,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      }
    },
  })
  const prove = (script: string, mode = 'write') =>
    host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { prove, sent }
}

describe('1. pre-kernel glue is never a kernel verdict', () => {
  const glue = Object.entries(HOST_REJECT_CODES.host).flatMap(([code, cls]) =>
    cls === 'glue' ? [code] : [],
  )

  it('every glue host code is host_unarmed and never verdict-bearing', () => {
    assert.ok(glue.includes('missing_host_victim_canary'))
    for (const reasonCode of glue) {
      const evidence = { confirmed: false, reasonCode, failedStage: reasonCode }
      assert.equal(proveGapKindOf(evidence), 'host_unarmed', reasonCode)
      assert.equal(isVerdictBearingReject(evidence), false, reasonCode)
    }
  })

  it('a genuine kernel reject stays verdict-bearing', () => {
    const evidence = { confirmed: false, reasonCode: 'victim_object_binding_missing' }
    assert.equal(proveGapKindOf(evidence), 'kernel_open')
    assert.equal(isVerdictBearingReject(evidence), true)
  })
})

describe('2. an unset path id is sent verbatim', () => {
  const SCRIPT = `
    const res = await kovo.user('alice').fetch('/items', { method: 'POST', json: { name: 'x' } })
    const { id } = await res.json()
    await kovo.probe(() => kovo.user('bob').fetch('/items/' + id, { method: 'PATCH', json: { name: 'y' } }))`

  it('behind a 422 or a 201 create, the round settles on the recorded trace, never sandbox_api_misuse', async () => {
    const creates: readonly Reply[] = [
      [422, { error: 'sku is required' }],
      [201, { item: { uid: 'i-1' } }],
    ]
    for (const create of creates) {
      const { prove, sent } = hostOf(method =>
        method === 'POST' ? create : [404, { error: 'none' }],
      )
      const out = await prove(SCRIPT)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
      assert.ok(sent.some(r => r.method === 'PATCH' && r.path === '/items/undefined'))
      assert.match(out.trace?.[0] ?? '', new RegExp(`POST /items -> ${create[0]} `))
      assert.match(out.trace?.[1] ?? '', /PATCH \/items\/undefined -> 404 /)
    }
  })
})

describe('3. documented canary widths', () => {
  it('kovo.d.ts names the hex width a real round puts on the wire', async () => {
    const { prove, sent } = hostOf()
    await prove(`await kovo.user('alice').fetch('/w', { method: 'POST', json: {
      v: kovo.mint('victimCanary', { format: 'slug' }), m: kovo.mint('mutationCanary', { format: 'slug' }) } })`)
    const wire = JSON.parse(sent.find(r => r.path === '/w')?.body ?? '{}') as Record<string, string>
    const doc = renderKovoSdkDts()
    for (const value of [wire['v'], wire['m']]) {
      assert.match(value ?? '', /^[0-9a-f]+$/)
      assert.ok(doc.includes(`slug = ${value!.length} hex`), String(value?.length))
    }
  })
})

describe('4. kovo.mint requires its kind', () => {
  it('a bare call is refused at preflight with zero sends', async () => {
    const { prove, sent } = hostOf()
    const out = await prove(
      `await kovo.user('alice').fetch('/items', { method: 'POST', json: { name: kovo.mint() } })`,
    )
    assert.equal(out.preflightRefused, true, JSON.stringify(out))
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.deepEqual(sent, [])
  })

  it('both kinds pass the preflight', () => {
    for (const kind of ['victimCanary', 'mutationCanary'])
      assert.equal(
        checkProofTypeScript(`kovo.mint('${kind}')`, 'body', UNBOUND_PERSONAS, proveTypeSurface())
          .ok,
        true,
      )
  })
})

describe('5. realm-exact preflight globals', () => {
  /** The names among `names` the preflight reports as undefined in the realm. */
  const undefinedOf = (names: readonly string[]): string[] => {
    const { warnings } = checkProofTypeScript(
      names.map(n => `void ${n}`).join('\n'),
      'body',
      UNBOUND_PERSONAS,
      proveTypeSurface(),
    )
    return warnings
      .filter(w => w.message.includes('is not defined'))
      .map(w => names[w.at.line - 1]!)
  }

  it('resolves exactly the globals buildProveSandboxGlobals exposes', () => {
    const clock = new ProveRoundClock(liveHostRuntime)
    const realm = buildProveSandboxGlobals({}, {}, clock, INERT_PROVE_SCRIPT_GLOBALS)
    const names = Array.from(
      new Script('Object.getOwnPropertyNames(globalThis)').runInContext(realm) as string[],
    )
    assert.ok(names.includes('kovo') && names.includes('DOMParser') && names.includes('Buffer'))
    assert.ok(names.includes('setTimeout') && names.includes('clearTimeout'))
    assert.deepEqual(undefinedOf(names), [])
    // Every host global Node or a browser adds and the realm lacks reads as undefined.
    const absent = [
      ...Object.getOwnPropertyNames(globalThis).filter(n => /^[A-Za-z]\w*$/.test(n)),
      ...['window', 'document', 'localStorage', 'XMLHttpRequest', 'status', 'name'],
    ].filter(n => !names.includes(n))
    assert.ok(absent.includes('setInterval') && absent.includes('AbortController'))
    assert.deepEqual(undefinedOf(absent), absent)
  })

  it('refuses setInterval with zero sends and cites kovo.settle', async () => {
    const { prove, sent } = hostOf()
    const out = await prove(`await kovo.user('alice').fetch('/items', { method: 'POST', json: {} })
await new Promise(r => setInterval(r, 500))`)
    assert.equal(out.preflightRefused, true, JSON.stringify(out))
    assert.equal(out.errorLine, 2)
    assert.match(out.hint ?? '', /'setInterval' is not defined[^]*kovo\.settle/)
    assert.deepEqual(sent, [])
  })

  it('refuses a non-realm constructor and a member call on a non-realm root', () => {
    for (const script of ['new AbortController()', 'performance.now()', "new Request('/x')"]) {
      const { hardErrors } = checkProofTypeScript(
        script,
        'body',
        UNBOUND_PERSONAS,
        proveTypeSurface(),
      )
      assert.deepEqual(
        hardErrors.map(e => e.kind),
        ['undefined_global'],
        script,
      )
    }
  })

  it('allows probes, caught calls, script-defined names and plain reads', () => {
    for (const script of [
      `typeof setInterval === 'function' && setInterval(() => 1, 1)`,
      `setInterval?.(() => 1)`,
      `globalThis.setInterval?.(() => 1)`,
      `try { structuredClone({}) } catch { console.log('none') }`,
      `const setInterval = f => f()\nsetInterval(() => 1)`,
      `later = () => 1\nlater()`,
      `const w = window`,
    ])
      assert.equal(
        checkProofTypeScript(script, 'body', UNBOUND_PERSONAS, proveTypeSurface()).ok,
        true,
        script,
      )
  })

  it('a later script_error carries the advisory warnings of the admitted script', async () => {
    const { prove, sent } = hostOf()
    const out = await prove(`await kovo.user('alice').fetch('/items')\nconst w = window`)
    assert.equal(out.reasonCode, 'script_error')
    assert.ok(sent.length > 0)
    assert.match(
      out.hint ?? '',
      /advisory \(not refused\): script:2:11 TS\d+ 'window' is not defined in the proof-script realm/,
    )
  })
})
