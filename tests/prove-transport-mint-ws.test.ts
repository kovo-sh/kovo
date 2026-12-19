/**
 * SDK v2 Hop 1a (typed mint slice): `kovo.mint.*` typed methods over the ONE keyed round mint closure.
 *
 * - The realm membrane carries the callable `kovo.mint` namespace's methods into proof scripts.
 * - A typed `kovo.mint.boolean` confirms the vulnerable loopback twin and never the inert clean twin (0% FP pin).
 * - `kovo.mint.canary` lays out the same host secrets as `kovo.mint('victimCanary' | 'mutationCanary', { format })`.
 * - `kovo.mint.callback` returns the `{ url, inertUrl }` pair as a coercion-guarded record.
 * - Option misuse fails fast as `sandbox_api_misuse`; preflight resolves typed calls to their exact mint kinds.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { typedMintCallOf } from '../src/server/verify/coding-prove/prove-mint-namespace-scan.ts'
import {
  TYPED_MINT_METHOD_KINDS,
  withTypedMintMethods,
} from '../src/server/verify/coding-prove/prove-mint-namespace.ts'
import type { ProveMintKind } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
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
  const bp = kovo.mint.boolean({ baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

async function proveBoolean(origin: string, script = BOOLEAN_SCRIPT) {
  const rt = await createSeamScanRuntime({ target: origin })
  disposers.push(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle: 'query_differential', mode: 'sqli_boolean', script })
}

/** A recording keyed mint: what each typed method delegated to. */
function recordingMint() {
  const calls: Array<{ kind: ProveMintKind; opts: Record<string, unknown> | undefined }> = []
  const mint = withTypedMintMethods((kind: ProveMintKind, opts?: Record<string, unknown>) => {
    calls.push({ kind, opts })
    return `h_${kind}_${calls.length}`
  })
  return { mint, calls }
}

describe('kovo.mint.* typed methods (one keyed mint path)', () => {
  it('confirms the vulnerable twin through kovo.mint.boolean inside the realm', async () => {
    const res = await proveBoolean(await loopback(true))
    assert.equal(res.confirmed, true, JSON.stringify(res))
  })

  it('0% FP: never confirms the inert clean twin with the same typed mint', async () => {
    const res = await proveBoolean(await loopback(false))
    assert.equal(res.confirmed, false, JSON.stringify(res))
  })

  it('canary lays out the keyed strict-field shapes; callback is a coercion-guarded pair', async () => {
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
        const m = kovo.mint.canary({ format: 'slug' })
        const o = kovo.mint.canary({ kind: 'owner', format: 'uuid' })
        const cb = kovo.mint.callback()
        console.log('pair', [typeof cb.url, typeof cb.inertUrl, cb.url !== cb.inertUrl].join('/'))
        await kovo.http('alice', { method: 'POST', url: '/api/x', json: { m, o }, role: 'setup' })
        String(cb)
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
    assert.match(String(out.hint), /kovo\.mint\.callback\(\) returned a record/)
    assert.match(consoleTextOf(out), /^pair string\/string\/true$/m)
  })

  it('maps each method onto exactly one keyed kind with its own options', () => {
    const { mint, calls } = recordingMint()
    mint.canary()
    mint.canary({ kind: 'owner', format: 'uuid' })
    mint.canary({ kind: 'victimCanary' })
    mint.origin()
    mint.redirect()
    mint.password('alice')
    mint.file({ webRoot: '/srv/www' })
    mint.expr({ template: '{a}*{b}' })
    mint.boolean({ baseValue: '7', style: 'numeric' })
    assert.deepEqual(calls, [
      { kind: 'mutationCanary', opts: {} },
      { kind: 'victimCanary', opts: { format: 'uuid' } },
      { kind: 'victimCanary', opts: {} },
      { kind: 'corsCanaryOrigin', opts: undefined },
      { kind: 'redirectCanary', opts: undefined },
      { kind: 'passwordCanary', opts: { persona: 'alice' } },
      { kind: 'fsSentinel', opts: { webRoot: '/srv/www' } },
      { kind: 'mathChallenge', opts: { template: '{a}*{b}' } },
      { kind: 'booleanPair', opts: { baseValue: '7', style: 'numeric' } },
    ])
    const cb = mint.callback({ carrier: 'json' }) as { url: string; inertUrl: string }
    assert.deepEqual(calls.slice(-2), [
      { kind: 'oobCanary', opts: { carrier: 'json' } },
      { kind: 'oobCanary', opts: { carrier: 'inert' } },
    ])
    assert.deepEqual({ ...cb }, { url: 'h_oobCanary_10', inertUrl: 'h_oobCanary_11' })
    assert.throws(() => `${cb as unknown as string}`, ProveSandboxApiMisuseError)
    assert.ok(Object.isFrozen(mint))
  })

  it('fails fast (no mint) on misused options', () => {
    const { mint, calls } = recordingMint()
    for (const misuse of [
      () => mint.canary({ kind: 'admin' }),
      () => mint.canary({ format: 'slug', extra: 1 }),
      () => mint.origin('https://x.test'),
      () => mint.redirect({ format: 'path' }),
      () => mint.password(42),
      () => mint.callback({ carrier: 'inert' }),
      () => mint.file('/srv/www'),
      () => mint.file(),
      () => mint.boolean(),
      () => mint.expr({ blindDir: '/tmp' }),
    ]) {
      assert.throws(misuse, ProveSandboxApiMisuseError, String(misuse))
    }
    assert.deepEqual(calls, [])
  })

  it('preflight resolves typed calls to exact kinds (literal canary kind), else dynamic', () => {
    const cases: Array<[string, ReturnType<typeof typedMintCallOf>]> = [
      ['kovo.mint.boolean({ baseValue: "1" })', { kind: 'typed', mint: 'booleanPair' }],
      ['kovo.mint.canary()', { kind: 'typed', mint: 'mutationCanary' }],
      [
        'kovo.mint.canary({ kind: "owner", format: "slug" })',
        { kind: 'typed', mint: 'victimCanary' },
      ],
      ['kovo.mint.password("alice")', { kind: 'typed', mint: 'passwordCanary' }],
      ['kovo.mint.canary({ kind })', { kind: 'dynamic' }],
      ['kovo.mint.canary({ ...o })', { kind: 'dynamic' }],
      ['kovo.mint.notAMethod()', { kind: 'dynamic' }],
      ['const f = kovo.mint.canary', { kind: 'dynamic' }],
      ['kovo.mint("victimCanary")', null],
    ]
    for (const [src, want] of cases) {
      const sf = ts.createSourceFile('s.ts', src, ts.ScriptTarget.Latest, true)
      let got: ReturnType<typeof typedMintCallOf> | undefined
      const visit = (n: ts.Node): void => {
        if (ts.isPropertyAccessExpression(n) && n.name.text === 'mint' && got === undefined)
          got = typedMintCallOf(n)
        ts.forEachChild(n, visit)
      }
      visit(sf)
      assert.deepEqual(got, want, src)
    }
    assert.ok(Object.keys(TYPED_MINT_METHOD_KINDS).length >= 8)
  })

  it('dry-run checklist credits the booleanPair premise from kovo.mint.boolean', () => {
    const lines = (script: string) =>
      proofContractChecklist(
        { oracle: 'query_differential', mode: 'sqli_boolean', script },
        () => {},
      ).lines
    const typed = lines(BOOLEAN_SCRIPT)
    assert.ok(
      typed.every(l => !/mints [^;]*missing/.test(l)),
      typed.join('\n'),
    )
    const none = lines(
      `await kovo.http('anonymous', { method: 'GET', url: '/x', role: 'baseline' })`,
    )
    assert.ok(
      none.some(l => /mints [^;]*missing/.test(l)),
      none.join('\n'),
    )
  })
})
