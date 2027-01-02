/**
 * Rung-1 contract for the generated proof-script SDK (`renderKovoSdkDts`, mounted at `/kovo-shared/kovo-sdk/kovo.d.ts`):
 * the declarations type-check together with a sample proof script, and their unions match the host's runtime truth
 * exactly (oracle manifest, the `kovo.mint` kinds the host admits, the `kovo.*` members a real proof round exposes).
 * Every OOB carrier and canary format agrees with `MINT_CONTRACT` across kovo.d.ts, `SDK_MINT_SPECS` and the host's
 * mint option parsers.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { get as httpGet } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { openCrossSiteOriginServer } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import { mintCrossSiteVirtualHost } from '../src/server/boundary/browser/cross-site-proxy.ts'
import {
  kovoCrossSiteApi,
  type KovoCrossSiteDeps,
} from '../src/server/verify/coding-prove/prove-cross-site.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import {
  renderKovoSdkDts,
  renderSlimKovoSdkDts,
} from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { ALLOWED_MINT_KINDS } from '../src/server/verify/coding-prove/prove-dialects-catalog.ts'
import {
  ORACLE_SPEC_REGISTRY,
  SDK_MINT_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'
import { canaryMintFormatOf } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { oobMintCarrierOf } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import {
  CANONICAL_PROVE_ORACLES,
  describeOracles,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { canarySecretBytesOf } from '../src/server/verify/coding-prove/prove-mint-formats.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const lit = (xs: Iterable<string>) => [...new Set(xs)].map(x => JSON.stringify(x))
const union = (xs: Iterable<string>) => lit(xs).join(' | ') || 'never'
/** Compile-time exact-equality of a declared union with a runtime list (missing or extra member => tsc error). */
const exact = (name: string, type: string, values: Iterable<string>) =>
  `const ${name}: [Exclude<${type}, ${union(values)}>] extends [never] ? ([Exclude<${union(values)}, ${type}>] ` +
  `extends [never] ? true : false) : false = true`

/** The runtime truth a real proof round reports: `kovo.*` members, admitted mint kinds. */
function loopbackHost(sent: string[] = []) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'kovo-sdk-dts-contract',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      sent.push(req.body ?? '')
      return { status: 200, headers: {}, body: '{}' }
    },
  })
}

/** The real `kovo.crossSite()` API over the real loopback virtual-origin server (no Chromium: no page is opened). */
async function openLoopbackCrossSite() {
  const targetOrigin = 'http://127.0.0.1:9'
  const controller = new AbortController()
  const server = await openCrossSiteOriginServer(
    new URL(targetOrigin),
    mintCrossSiteVirtualHost(),
    {
      scheme: 'http:',
      universe: CANONICAL_LOGIN,
      extraUpstreams: new Map(),
      wsCookies: { kind: 'unobserved' },
      custody: { kind: 'read_only' },
      isLabOrigin: () => false,
    },
    controller.signal,
  )
  const deps: KovoCrossSiteDeps = {
    gate: <T>(op: () => Promise<T>) => op(),
    callScript: () => assert.fail('no script callback is passed'),
    onCounter: undefined,
    port: {
      kind: 'bound',
      dial: async () => CANONICAL_DIAL,
      open: async () => ({
        kind: 'open',
        dial: CANONICAL_DIAL,
        origin: server.origin,
        targetOrigin,
        setRoutes: server.setRoutes.bind(server),
        requests: server.requests.bind(server),
        onRequest: server.onRequest.bind(server),
        newPage: async () => assert.fail('no page is opened'),
        close: () => server.close(),
      }),
    },
    targetOrigin,
    allowedOrigins: [],
    hasPersona: () => false,
    custody: {
      resolveUrl: (u: string) => u,
      resolveText: (t: string) => t,
      resolveMatcher: (t: string) => ({ hostMatcher: t }),
    },
    mask: (t: string) => t,
    secrets: {
      placeholders: new Map(),
      port: {
        allowedOrigins: new Set<string>(),
        personaLoginOrigins: () => new Set<string>(),
        vaultSecret: () => null,
        stepUpFactorCode: () => null,
      },
    },
    signal: controller.signal,
    emitCounter: () => undefined,
    onOriginOpened: () => undefined,
    onPageOpened: () => undefined,
    uncoveredOrigins: new Set(),
    sinkNonce: () => ({ kind: 'unarmed' }),
    liveEntry: (_persona, _custody, op) => op(),
  }
  const api = await kovoCrossSiteApi(deps)()
  const get = (path: string) =>
    new Promise<void>((resolve, reject) => {
      const headers = {
        host: new URL(server.origin).host,
        'proxy-authorization': server.proxy.authorizationHeader,
        connection: 'close',
      }
      const { port } = server.proxy
      httpGet({ host: '127.0.0.1', port, path: server.origin + path, headers }, res =>
        res.resume().on('end', resolve),
      ).on('error', reject)
    })
  return { api, get, [Symbol.asyncDispose]: () => api.close() }
}

async function runtimeSurface() {
  const out = await loopbackHost().runProofScript({
    oracle: 'tenancy_canary',
    script: `
      console.log('members', Object.keys(kovo).sort().join(','))
      console.log('crossSite', Object.keys(kovo.crossSite).sort().join(','))
      // Computed kind: the static pre-flight linter rejects literal unknown kinds before any round runs.
      const probeKind = ['__unknown', 'kind__'].join('_')
      try { kovo.mint(probeKind) } catch (e) {
        console.log('mintKinds', /one of: \\[([^\\]]*)\\]/.exec(e.message)[1].split(', ').join(','))
      }
      await kovo.user('alice').fetch('/api/x')
    `,
  })
  const notes = consoleNotesOf(out)
  const note = (label: string) => {
    const list = notes[label]?.split(',') ?? []
    assert.ok(
      list.length > 0,
      `runtime console line ${label} missing: ${JSON.stringify(out.console)}`,
    )
    return list
  }
  return { members: note('members'), mintKinds: note('mintKinds'), crossSite: note('crossSite') }
}

function compile(files: Readonly<Record<string, string>>): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const base = {
    getSourceFile: host.getSourceFile,
    fileExists: host.fileExists,
    readFile: host.readFile,
  }
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : base.getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || base.fileExists(name)
  host.readFile = name => files[name] ?? base.readFile(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts.getPreEmitDiagnostics(program).map(d => {
    const where = d.file
      ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
      : ''
    return `${where} ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
  })
}

describe('kovo.d.ts proof-script SDK contract', () => {
  const dts = renderKovoSdkDts()

  it('documents formatted canaries: every format at its runtime width and the uuid mutation refusal', () => {
    const flat = dts.replace(/\s*\n\s*\*\s*/g, ' ')
    for (const kind of ['victimCanary', 'mutationCanary'] as const) {
      const width = (format: 'slug' | 'email' | 'httpsUrl') => canarySecretBytesOf(kind, format) * 2
      assert.ok(flat.includes(`slug = ${width('slug')} hex`), kind)
      assert.ok(flat.includes(`email = \`<${width('email')} hex>@`), kind)
      assert.ok(flat.includes(`\`https://<${width('httpsUrl')} hex>.`), kind)
    }
    assert.match(flat, /formatted victimCanary seeds the owner's object in every mode/)
    assert.doesNotMatch(flat, /baseline object id \(read mode\)/)
    assert.match(flat, /A uuid mutationCanary is refused at mint .*use `format: 'slug'`/)
    const mintDoc =
      renderProveSdkDocs().find(d => d.file === '03-mint-and-handles.md')?.markdown ?? ''
    assert.match(
      mintDoc,
      /Strict fields \(slug \/ email \/ uuid \/ httpsUrl\) take a formatted mint/,
    )
    assert.match(mintDoc, /kovo\.mint\('victimCanary', \{ format: 'slug' \}\)/)
  })

  it('documents crossSite.waitForRequest: `timeout` (not `timeoutMs`) and `r.method` as a string property', () => {
    const block = (name: string) =>
      new RegExp(`interface ${name} \\{\\n[\\s\\S]*?\\n\\}`).exec(dts)?.[0] ?? ''
    const request = block('KovoCrossSiteRequest')
    assert.match(request, /string property: read `r\.method`, not `r\.method\(\)`/)
    assert.match(request, /\n  readonly method: string\n/)
    const origin = block('KovoCrossSiteOrigin')
    assert.match(origin, /`\{ timeout\?: number \}` in ms \(not `timeoutMs`\)/)
    assert.match(origin, /`r\.method` is a property/)
  })

  it('crossSite.waitForRequest refuses { timeoutMs } by name and accepts { timeout } on a real capture', async () => {
    await using xs = await openLoopbackCrossSite()
    for (const options of [{ timeoutMs: 1000 }, { timeout: 1000, timeoutMs: 1000 }])
      assert.throws(
        () => xs.api.waitForRequest('/cb', options),
        (err: unknown) => {
          assert.ok(err instanceof ProveSandboxApiMisuseError)
          assert.equal(err.reasonCode, 'sandbox_api_misuse')
          assert.ok(
            err.message.includes(
              "crossSite.waitForRequest uses Playwright's { timeout } (ms), not timeoutMs",
            ),
            err.message,
          )
          return true
        },
      )
    assert.throws(() => xs.api.waitForRequest('/cb', { delay: 1 }), /unknown option "delay"/)
    const pending = xs.api.waitForRequest('/cb', { timeout: 1000 })
    await xs.get('/cb')
    const seen = await pending
    assert.equal(seen.method, 'GET')
    assert.equal(seen.path, '/cb')
  })

  it('is deterministic and transpiles without syntax errors', () => {
    assert.equal(renderKovoSdkDts(), dts)
    const out = ts.transpileModule(dts, { fileName: 'kovo.ts', reportDiagnostics: true })
    assert.deepEqual(out.diagnostics ?? [], [])
  })

  it('type-checks a sample proof script and matches the runtime oracle / mint / member sets exactly', async () => {
    const surface = await runtimeSurface()
    const oracles = describeOracles()
    const routable = oracles.flatMap(r => [r.canonical, ...r.aliases])
    for (const kind of ALLOWED_MINT_KINDS) assert.ok(surface.mintKinds.includes(kind), kind)
    // Routing notes name settlement slots as bare backticked identifiers (`probe`, `afterRead`).
    const noteRoles = oracles.flatMap(r => [...(r.note ?? '').matchAll(/`(\w+)`/g)].map(m => m[1]!))
    assert.ok(noteRoles.length > 0, 'routing notes name role tags')
    const sample = `
      ${exact('oracleNames', 'KovoOracleName', routable)}
      ${exact('canonicalOracles', 'KovoCanonicalOracle', CANONICAL_PROVE_ORACLES)}
      ${exact('mintKinds', 'KovoMintKind', surface.mintKinds)}
      ${exact('members', 'keyof typeof kovo', surface.members)}
      ${exact('crossSiteMembers', 'keyof KovoCrossSiteApi', surface.crossSite)}
      const dialectOracles: KovoOracleName[] = [${lit(oracles.flatMap(r => r.dialects.map(d => d.oracle)))}]
      const noteRoles: KovoExchangeRole[] = [${lit(noteRoles)}]
      async function proof(): Promise<void> {
        const victim = kovo.personas.find(p => p.authenticated)?.id ?? 'anonymous'
        const canary: string = kovo.mint('victimCanary', { format: 'uuid' })
        const email: string = kovo.mint('mutationCanary', { format: 'email' })
        const cb: string = kovo.mint('mutationCanary', { format: 'httpsUrl' })
        const setup = await kovo.setup(() => kovo.user(victim).fetch('/api/items', { method: 'POST', json: { name: canary } }))
        const id = String(((await setup.json()) as { id: string }).id)
        const probe = (await kovo.probe(() => kovo.user('attacker').fetch('/api/items/' + id))).probe
        if (!probe.ok) console.log('status', probe.status)
        const owner = kovo.personas.find(p => p.authenticated && p.id !== victim)?.id ?? victim
        await kovo.control('recheck', () => kovo.user(owner).fetch('/api/items/' + id), {
          observe: () => kovo.user(owner).fetch('/api/items'),
        })
        await kovo.user('attacker').fetch('/api/items/' + id, { method: 'PATCH', json: { pid: owner } })
        await kovo.control(() => kovo.users.anon.fetch('/api/items/' + id))
        // @ts-expect-error: the role / seed builders are gone (host-synthesized negative controls)
        kovo.principals('cross_tenant')
        // @ts-expect-error: the linear sugar is gone (user.fetch / kovo.users)
        await kovo.view(owner, '/api/items/' + id)
        const pair = kovo.mint('booleanPair', { baseValue: '42', style: 'numeric' })
        await kovo.control('trueArm', () => kovo.user(victim).fetch('/search', { query: { q: pair.trueArm } }))
        // @ts-expect-error: a control names a settlement slot, never the probe's own
        await kovo.control('probe', () => kovo.user(victim).fetch('/search'))
        const math = kovo.mint('mathChallenge', { mode: 'ssti' })
        const fs = kovo.mint('fsSentinel', { webRoot: '/srv/www' })
        const ops = kovo.mint('booleanOperands', { format: 'alphanumeric' })
        const snap = kovo.mint('fsSnapshot')
        const fsTriple: [string, string, string] = [fs.path, fs.dir, fs.nonce]
        console.log('handles', [math.id, math.expr, fsTriple, snap.seq, ops.bEqual, email, cb])
        console.log('dose', kovo.mint('timingDose', { unitSeconds: 1 }))
        const typed: string = kovo.mint('victimCanary', { format: 'uuid' })
        const live: string = kovo.mint('oobCanary', { carrier: 'json', reply: new Response('a') })
        const inert: string = kovo.mint('oobCanary', { carrier: 'inert' })
        const urls: string[] = [kovo.mint('corsCanaryOrigin'), kovo.mint('redirectCanary')]
        const password = kovo.mint('passwordCanary', { persona: 'alice' })
        console.log('typed', [typed, live, inert, urls, password.kind, kovo.mint('mathChallenge').challengeId])
        // @ts-expect-error: an unknown option key of a known kind
        kovo.mint('victimCanary', { kind: 'owner' })
        // @ts-expect-error: kovo.mint is one keyed call, never a namespace
        kovo.mint.invoice()
        const guest: KovoUser = kovo.users.anon
        const viewers = async (u: KovoUser) => (await u.fetch('/api/items')).status
        console.log('anon', [guest.authenticated, await viewers(guest)])
        const res = await kovo.user(victim).fetch('/x')
        const text: string = (await res.text())
        console.log('decoded', [text.length, (await res.json())])
        // @ts-expect-error: a Web Response body is a ReadableStream | null, never a string (read await res.text())
        res.body.length
        const trailerStatus: string | null = res.trailers.get('grpc-status')
        void trailerStatus
        // @ts-expect-error: fsSentinel needs { webRoot }
        kovo.mint('fsSentinel')
        // @ts-expect-error: format is not a kind-agnostic option (only victimCanary / mutationCanary take it)
        kovo.mint('redirectCanary', { format: 'email' })
        // @ts-expect-error: unknown canary format
        kovo.mint('mutationCanary', { format: 'phone' })
        const recorded: (string | null)[] = [probe.exchangeId, setup.exchangeId]
        console.log('recorded', recorded)
        // @ts-expect-error: kovo.matrix is retired (the host auto-matrix sweeps planted owner rows itself)
        await kovo.matrix({ template: '/n/1', owner: victim })
        // @ts-expect-error: the v1 helpers are gone (kovo.setup / kovo.control / kovo.probe / user.loginAs)
        await kovo.storedCompute({ store: async () => 1, read: () => kovo.user(victim).fetch('/notes/seed') })
        // @ts-expect-error: the v1 proof marker is gone (kovo.setup / kovo.control / kovo.probe)
        await kovo.prove({ probe: () => kovo.user(victim).fetch('/x') })
        // @ts-expect-error: the v1 differential is gone (kovo.control / kovo.probe)
        await kovo.diff({ probe: () => kovo.user(victim).fetch('/x') })
        // @ts-expect-error: the v1 slot binder is gone (kovo.control('<slot>', fn))
        kovo.bind({ afterRead: probe })
        // @ts-expect-error: the v1 transport is gone (user.fetch)
        await kovo.http(victim, '/x')
        // @ts-expect-error: the v1 browser bridge is gone (user.newPage())
        await kovo.browser.visit(victim, '/x')
        // @ts-expect-error: the vault placeholder is per user (kovo.users.owner.secret(slot))
        kovo.secret(victim, 'password')
        const page = await kovo.fetchPageBundles(victim, '/', { match: /api\\//, maxBundles: 4 })
        const view = await kovo.user(victim).newPage()
        await view.goto('/')
        const ws = await kovo.ws(victim, { url: '/ws' })
        console.log('seen', [page.bundleUrls.length, view.url(), ws.connected, kovo.state?.keys()])
        const hmac = await crypto.subtle.importKey('raw', new TextEncoder().encode('k'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
        const mac: ArrayBuffer = await crypto.subtle.sign('HMAC', hmac, new TextEncoder().encode('m'))
        const zip: Uint8Array = archive.zip([{ name: '../x.txt', data: 'x' }, { name: 'b', data: new Uint8Array(mac) }])
        const form = new FormData()
        form.append('file', new Blob([archive.tar([{ name: 'a/b.txt', data: new Blob(['y']) }])]), 'a.tar')
        console.log('archive', [zip.length, form.has('file')])
        // @ts-expect-error: archive entries are { name, data }
        archive.zip([{ path: 'a', data: 'x' }])
        afterEach(async () => { await kovo.user(victim).fetch('/api/items/' + id, { method: 'DELETE' }) })
        // @ts-expect-error: not a mint kind the host admits
        kovo.mint('notAMintKind')
        // @ts-expect-error: the top-level verbs are gone (user.fetch with { method })
        await kovo.get(victim, '/x')
        const first = kovo.users.owner
        if (first) await first.fetch('/x', { method: 'POST', json: {} })
        const xs: KovoCrossSiteOrigin = await kovo.crossSite(origin => ({
          '/': '<form method="POST" action="' + kovo.origin + '/x"></form>',
          '/go': { status: 302, headers: { location: origin + '/cb' } },
        }))
        const xsAnonPage: KovoPage = await xs.newPage()
        const xsOwnerPage: KovoPage = await xs.newPage(first ?? kovo.users.anon)
        const xsReq: KovoCrossSiteRequest = await xs.waitForRequest('/cb', { timeout: 1000 })
        const xsMethod: string = xsReq.method
        // @ts-expect-error: a captured cross-site request's method is a string property, not a method
        xsReq.method()
        // @ts-expect-error: waitForRequest takes Playwright's { timeout }, not { timeoutMs }
        await xs.waitForRequest('/cb', { timeoutMs: 1000 })
        const xsPageMethod: string = (await xsAnonPage.waitForRequest('/cb', { timeout: 1000 })).method()
        const xsReqs: readonly KovoCrossSiteRequest[] = xs.requests()
        await xsAnonPage.close()
        await xsOwnerPage.close()
        await xs.close()
        const sent = await kovo.crossSite.submitForm(kovo.users.anon, {
          action: '/x', method: 'POST', enctype: 'multipart/form-data', fields: { a: canary }, waitMs: 1000,
          files: [{ name: 'f', filename: 'f.txt', contentType: 'text/plain', content: 'x' }],
        })
        const sentStatus: number = sent.status
        const heard = await kovo.crossSite.ws('attacker', {
          url: '/ws', protocol: ['v1'], messages: ['hi'], waitMessages: 1, timeoutMs: 1000,
        })
        const heardAll: [boolean, number | null, readonly string[], string] =
          [heard.connected, heard.closeCode, heard.messages, heard.origin]
        console.log('transports', [sentStatus, sent.origin, heardAll])
        // @ts-expect-error: a form sends GET or POST only
        await kovo.crossSite.submitForm(kovo.users.anon, { action: '/x', method: 'PUT', fields: {} })
        // @ts-expect-error: a browser socket takes no headers
        await kovo.crossSite.ws(kovo.users.anon, { url: '/ws', headers: {} })
        console.log('xs', [xs.origin, xsMethod, xsPageMethod, xsReqs.length])
        // @ts-expect-error: the old CSRF-only wrapper options are gone
        await kovo.crossSite({ victim: kovo.users.anon, method: 'POST', url: '/x', read: '/me' })
      }
      // SDK v2: every user carries { id, role, tenant } metadata and (await res.json()) is any (read fields directly).
      const userMeta = (u: KovoUser): [string, string | null, string | null] => [u.id, u.role, u.tenant]
      const jsonIsAny: 0 extends 1 & Awaited<ReturnType<KovoResponse['json']>> ? true : false = true
      void [oracleNames, canonicalOracles, mintKinds, members, crossSiteMembers, dialectOracles]
      void [noteRoles, proof, userMeta, jsonIsAny]
    `
    assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/proof.ts': sample }), [])
    assert.deepEqual(Object.keys(SDK_SURFACE_SPEC.members).sort(), [...surface.members].sort())
    assert.deepEqual(Object.keys(SDK_SURFACE_SPEC.mints).sort(), [...surface.mintKinds].sort())
  })

  it('the slim /kovo-shared/kovo.d.ts index type-checks over the full d.ts it references; a drifted member fails', () => {
    const slim = renderSlimKovoSdkDts()
    const script = `
      const o: string = kovo.origin
      const r: 0 | 1 | 2 = kovo.round
      void [o, r]
    `
    // Checked as a `.ts` module (`skipLibCheck` skips `.d.ts` bodies): its `/// <reference>` pulls in the full file.
    const index = '/kovo-shared/kovo-index.ts'
    const files = { '/kovo-shared/kovo-sdk/kovo.d.ts': dts, [index]: slim }
    assert.deepEqual(compile({ ...files, '/work/proof.ts': script }), [])
    const drifted = slim.replace('  readonly origin: string\n', '  readonly origin: number\n')
    assert.notEqual(drifted, slim)
    const errors = compile({ ...files, [index]: drifted, '/work/proof.ts': script })
    assert.ok(
      errors.some(e => e.includes('Subsequent property declarations must have the same type')),
      errors.join('\n'),
    )
  })

  it('declares kovo as an ambient global visible to ES-module proof scripts under --strict', () => {
    const moduleScript = `
      export async function proof(): Promise<number> {
        const c: string = kovo.mint('mutationCanary', { format: 'slug' })
        const res = (await kovo.probe(() => kovo.user('alice').fetch('/api/x', { method: 'POST', json: { c } }))).probe
        return res.status
      }
    `
    assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/proof.mts': moduleScript }), [])
  })

  it('scripts annotated with the standard DOM types (Response, RequestInit, Event, EventListener) type-check', () => {
    const domScript = `
      export async function proof(): Promise<void> {
        const r: Response = await kovo.users.anon.fetch('/x')
        let c: Response | undefined = r.clone()
        const kr = await kovo.users.anon.fetch('/x')
        const t: string | null = kr.trailers.get('grpc-status')
        const statusOf = (res: Response): number => res.status
        const stream: ReadableStream<Uint8Array> | null = kr.body
        const used: boolean = kr.bodyUsed
        const form: FormData = await kr.formData()
        const h: Headers = kr.headers
        const ct: string = kr.headers['content-type']
        const pairs: [string, string][] = kr.headers.entries().map(([k, v]) => [k, v])
        for (const [k, v] of kr.headers) void [k, v]
        const init: RequestInit = {
          method: 'POST',
          headers: { 'content-type': 'application/grpc-web+proto' },
          body: new Uint8Array([0, 0, 0, 0, 0]),
        }
        await kovo.users.anon.fetch('/rpc', init)
        await kovo.users.anon.fetch(new URL('/rpc', kovo.origin), { credentials: 'include', cache: 'no-store' })
        await kovo.users.anon.fetch(new URL('/rpc', kovo.origin), { mode: 'cors', keepalive: true })
        await kovo.jar().fetch(new URL('/rpc', kovo.origin), { credentials: 'include' })
        const bytes: Uint8Array<ArrayBufferLike> = new Uint8Array(4)
        await kovo.users.anon.fetch('/rpc', { method: 'PUT', headers: new Headers([['x-a', '1']]), body: bytes })
        await kovo.users.anon.fetch('/rpc', { headers: [['x-a', '1']], redirect: 'error' })
        const es = new kovo.users.anon.EventSource('/events')
        es.addEventListener('msg', (ev: Event) => { void (ev as MessageEvent).data })
        const fn: EventListener = () => {}
        es.addEventListener('msg', fn)
        es.removeEventListener('msg', fn)
        es.addEventListener('msg', ev => { void ev.data })
        es.addEventListener('msg', { handleEvent: (ev: Event) => void ev.type }, { once: true })
        es.addEventListener('msg', (ev: KovoMessageEvent) => void ev.lastEventId, true)
        es.onmessage = ev => void ev.data
        es.onerror = ev => void ev.timeStamp
        void [c, t, statusOf(kr), stream, used, form, h, ct, pairs]
        c = undefined
      }
    `
    assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/dom.mts': domScript }), [])
  })

  it('mutationCanary takes every 128-bit strict-field format and the wire carries the shaped value verbatim', async () => {
    const shapes = {
      slug: /^[0-9a-f]{34}$/,
      email: /^[0-9a-f]{34}@kovo-mint\.invalid$/,
      httpsUrl: /^https:\/\/[0-9a-f]{34}\.kovo-mint\.invalid\/cb$/,
      url: /^https:\/\/[0-9a-f]{34}\.kovo-mint\.invalid\/cb$/,
    }
    const formats = Object.keys(shapes)
    const sent: string[] = []
    await loopbackHost(sent).runProofScript({
      oracle: 'tenancy_canary',
      script: `
        for (const format of ${JSON.stringify(formats)}) {
          await kovo.user('alice').fetch('/api/x', { method: 'POST', json: { format, v: kovo.mint('mutationCanary', { format }) } })
        }
      `,
    })
    const wire = new Map(
      sent
        .filter(b => b.startsWith('{'))
        .map(b => JSON.parse(b) as { format: string; v: string })
        .map(b => [b.format, b.v]),
    )
    for (const [format, re] of Object.entries(shapes))
      assert.match(wire.get(format) ?? '', re, format)
    assert.equal(canaryMintFormatOf('mutationCanary', 'default', ['mutationCanary']), undefined)
    // A v4 UUID's 122 random bits sit below the 128-bit mutation canary bar: refused at mint, never shaped.
    assert.throws(
      () => canaryMintFormatOf('mutationCanary', 'uuid', ['mutationCanary']),
      /refuses \{ format: "uuid" \}/,
    )
    assert.throws(
      () => canaryMintFormatOf('oobCanary', 'email', ['oobCanary']),
      /only victimCanary \/ mutationCanary accept/,
    )
    assert.throws(
      () => canaryMintFormatOf('mutationCanary', 'phone', ['mutationCanary']),
      /got kind/,
    )
  })

  describe('MINT_CONTRACT agreement', () => {
    const { oobCarriers, canaryFormats, formattedCanaryKinds, personaArity } = MINT_CONTRACT

    it('kovo.d.ts declares exactly the contract carriers and the formats each kind mints, no alias', () => {
      // `url` is the undeclared alias of `httpsUrl`; a `mutationCanary` refuses `uuid` at mint.
      const victimCanary = canaryFormats.filter(f => f !== 'url')
      const declared = { victimCanary, mutationCanary: victimCanary.filter(f => f !== 'uuid') }
      const optsOf = (kind: string, key: string) =>
        `NonNullable<KovoMintCatalog['${kind}']['opts']['${key}']>`
      const sample = [
        exact('oobCarriers', optsOf('oobCanary', 'carrier'), oobCarriers),
        ...formattedCanaryKinds.map(k => exact(`${k}Formats`, optsOf(k, 'format'), declared[k])),
        `void [oobCarriers, ${formattedCanaryKinds.map(k => `${k}Formats`).join(', ')}]`,
      ].join('\n')
      assert.deepEqual(compile({ '/kovo-sdk/kovo.d.ts': dts, '/work/contract.ts': sample }), [])
    })

    it('SDK_MINT_SPECS carries every contract format / carrier and no stray canary format', () => {
      assert.equal(oobCarriers.length, 9)
      assert.equal(canaryFormats.length, 6)
      for (const kind of formattedCanaryKinds) {
        assert.deepEqual(SDK_MINT_SPECS[kind].formats, canaryFormats, kind)
        assert.ok(SDK_MINT_SPECS[kind].optionKeys.includes('format'), kind)
      }
      const formatted: readonly string[] = formattedCanaryKinds
      for (const [kind, spec] of Object.entries(SDK_MINT_SPECS))
        if (!formatted.includes(kind))
          assert.ok(!spec.formats.some(f => (canaryFormats as readonly string[]).includes(f)), kind)
      const listed = [...SDK_MINT_SPECS.oobCanary.summary.matchAll(/'(\w+)'/g)].map(m => m[1])
      assert.deepEqual(listed, oobCarriers)
    })

    it('the host mint parsers admit exactly the contract carriers and formats', () => {
      assert.equal(oobMintCarrierOf(undefined), oobCarriers[0])
      for (const carrier of oobCarriers) assert.equal(oobMintCarrierOf({ carrier }), carrier)
      assert.throws(() => oobMintCarrierOf({ carrier: 'ftp' }), /unsupported options/)
      for (const kind of formattedCanaryKinds)
        for (const format of canaryFormats) {
          // A v4 UUID's 122 random bits sit below the 128-bit mutation canary bar: refused at mint.
          if (kind === 'mutationCanary' && format === 'uuid') {
            assert.throws(
              () => canaryMintFormatOf(kind, format, [kind]),
              /refuses \{ format: "uuid" \}/,
            )
            continue
          }
          assert.equal(
            canaryMintFormatOf(kind, format, [kind]),
            format === 'default' ? undefined : format,
            `${kind} ${format}`,
          )
        }
      for (const format of canaryFormats.filter(f => f !== 'default'))
        assert.throws(
          () => canaryMintFormatOf('oobCanary', format, ['oobCanary']),
          /only victimCanary/,
        )
    })

    it('every compiled mode carries a contract persona pairing whose preamble prefixes its example', () => {
      for (const spec of ORACLE_SPEC_REGISTRY)
        for (const mode of spec.modes) {
          assert.ok(
            Object.hasOwn(personaArity, mode.personas),
            `${mode.dialectId} ${mode.personas}`,
          )
          assert.ok(mode.exampleScript.startsWith(personaPreamble(mode.personas)), mode.dialectId)
        }
    })
  })

  describe('seeded into the run-shared plane', () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-sdk-dts-'))
    after(() => rmSync(root, { recursive: true, force: true }))

    it('every workspace shell reads $KOVO_SHARED/kovo-sdk/kovo.d.ts (read-only plane, host-written)', async () => {
      const sandbox = createSeamSandbox({
        timeline: UNRECORDED_TURN0,
        leaseMode: 'sticky_workspace',
        // Loopback "container": a real bash with the shared plane where the worker backend mounts it (`KOVO_SHARED`).
        pool: {
          acquire: async (_signal, mounts) => ({
            session: {
              shellExec: async req => {
                const run = spawnSync('bash', ['-c', req.command], {
                  env: { PATH: process.env['PATH'] ?? '', KOVO_SHARED: mounts?.sharedDir ?? '' },
                  encoding: 'utf8',
                })
                return {
                  exitCode: run.status ?? 1,
                  signal: run.signal,
                  timedOut: false,
                  durationMs: 0,
                  totalBytes: run.stdout.length + run.stderr.length,
                  stdout: run.stdout,
                  stderr: run.stderr,
                  truncated: false as const,
                }
              },
              close: async () => undefined,
            },
            release: async () => undefined,
          }),
        },
        bump: () => undefined,
        seedSharedPlane: () => undefined,
        runScratchDir: join(root, 'run_sdk_0001'),
      })
      const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
      const file = join(ws.shared.hostDir, 'kovo-sdk', 'kovo.d.ts')
      assert.equal(readFileSync(file, 'utf8'), dts)
      assert.equal(statSync(file).mode & 0o777, 0o644)
      const res = await ws.sandbox.execBash({ command: 'cat "$KOVO_SHARED/kovo-sdk/kovo.d.ts"' })
      assert.equal(res.stdout, dts)
      // `/kovo-shared/kovo.d.ts` is the compact member index over the full file above.
      assert.equal(
        readFileSync(join(ws.shared.hostDir, 'kovo.d.ts'), 'utf8'),
        renderSlimKovoSdkDts(),
      )
      await ws.release()
      await sandbox.dispose()
    })
  })
})
