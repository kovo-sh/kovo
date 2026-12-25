/**
 * The one keyed `kovo.mint(kind, opts)` inside a real proof round (loopback, <5s).
 *
 * - A `booleanPair` confirms the vulnerable loopback twin and never the inert clean twin (0% FP pin).
 * - The canary kinds lay out the strict-field shapes on the wire; a record-returning kind is coercion-guarded.
 * - A non-literal option typo, which the TypeChecker preflight cannot prove, still fails closed at run time.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Loopback rows endpoint: `evaluates` = the vulnerable twin (row only when the injected comparison holds). */
async function loopback(evaluates: boolean): Promise<string> {
  const srv = createServer((req, res) => {
    const raw = new URL(req.url ?? '/', 'http://x').searchParams.get('id') ?? ''
    const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
    const matches = !evaluates || !eq || Number(eq[1]) === Number(eq[2])
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

const BOOLEAN_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  kovo.bind({ baseline: await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base) }) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

async function proveBoolean(origin: string, script = BOOLEAN_SCRIPT) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'query_differential', mode: 'sqli_boolean', script })
}

describe('kovo.mint(kind, opts) in a round', () => {
  it('confirms the vulnerable twin through a booleanPair mint inside the realm', async () => {
    const res = await proveBoolean(await loopback(true))
    assert.equal(res.confirmed, true, JSON.stringify(res))
  })

  it('0% FP: never confirms the inert clean twin with the same mint', async () => {
    const res = await proveBoolean(await loopback(false))
    assert.equal(res.confirmed, false, JSON.stringify(res))
  })

  it('canary kinds lay out the strict-field shapes; a record mint is coercion-guarded', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'typed-mint-wire',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => {
        sent.push(req.body ?? '')
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const m = kovo.mint('mutationCanary', { format: 'slug' })
        const o = kovo.mint('victimCanary', { format: 'uuid' })
        const bp = kovo.mint('booleanPair', { baseValue: '1' })
        console.log('pair', [typeof bp.trueArm, typeof bp.falseArm, bp.trueArm !== bp.falseArm].join('/'))
        await kovo.http('alice', { method: 'POST', url: '/api/x', json: { m, o } })
        String(bp)
      `,
    })
    const body = JSON.parse(sent[0] ?? '{}') as { m?: string; o?: string }
    assert.match(body.m ?? '', /^[0-9a-f]{34}$/, sent[0])
    assert.match(
      body.o ?? '',
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      sent[0],
    )
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.match(String(out.hint), /kovo\.mint\("booleanPair"\) returned a record/)
    assert.match(consoleTextOf(out), /^pair string\/string\/true$/m)
  })

  it('refuses an option key the kind does not take, with no send', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'keyed-mint-misuse',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => {
        sent.push(req.url)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    // Untyped option bags: the preflight admits them, the mint itself refuses.
    for (const [kind, key] of [
      ['victimCanary', 'kind'],
      ['redirectCanary', 'format'],
      ['corsCanaryOrigin', 'format'],
      ['mathChallenge', 'blindDir'],
    ] as const) {
      const out = await host.runProofScript({
        oracle: 'tenancy_canary',
        script: `const opts = JSON.parse('{"${key}":"x"}')
await kovo.http('alice', { method: 'POST', url: '/x', json: { v: kovo.mint('${kind}', opts) } })`,
      })
      assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
      assert.notEqual(out.preflightRefused, true, kind)
      assert.match(String(out.hint), new RegExp(`"${kind}"\\): unsupported option\\(s\\) ${key}`))
    }
    assert.deepEqual(sent, [])
  })
})
