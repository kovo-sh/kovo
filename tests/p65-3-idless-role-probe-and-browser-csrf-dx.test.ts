/**
 * Two rejections name their way out (Rung 1, `$0`; real apps, broker, Chromium, `CodingProveHost` and kernel):
 *   - a tenancy probe of a search route, whose varied value is query text, points to a role probe of the same tenant;
 *     a disclosure already sealed for review keeps saying so instead;
 *   - a cross-site request whose victim holds no attested session cookie says so, and shows how a stored script on a
 *     form route is proved. `tests/psdk2-w0-blocks-and-hints.test.ts` runs that worked script verbatim.
 * Neither verdict moves: code, stage and confirmation are pinned beside each hint.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, it, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  plainRejectHintOf,
  REJECT_EXAMPLES,
} from '../src/server/verify/coding-prove/prove-reject-plain-text.ts'
import type { ProveRejectionFacts } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { LIST_ROLE_PROBE_RECIPE } from '../src/server/verify/coding-prove/sdk-docs-recipes.ts'
import {
  type AppCopy,
  ONE_WORKSPACE,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
  USERS,
} from './helpers/authz-core-loopback.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { proveReq } from './helpers/prove-render-req.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

const factOf = (out: ProofScriptOutcome) => {
  const witness = (out.rejectionFacts as ProveRejectionFacts | undefined)?.witness
  return witness?.kind === 'typed_fact' ? witness.fact : null
}
const textOf = (out: ProofScriptOutcome): string =>
  renderProveRun(proveReq(out.oracle, { savedSeq: 1 }), out, new KovoRunRecipeCards()).text
const diagnosisOf = (out: ProofScriptOutcome): string =>
  textOf(out)
    .split('\n')
    .find(l => l.startsWith('diagnosis: ')) ?? ''

/** A search over every record, by free text; `roleChecked`: the member role is refused it. */
const searchApp = (roleChecked: boolean) => async (): Promise<AppCopy> => {
  const notes: string[] = []
  const server = createServer(async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const send = (status: number, body: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    const who = USERS.get(req.headers.authorization ?? '')
    if (who === undefined) return send(401, { error: 'unauthenticated' })
    const { pathname, searchParams } = new URL(req.url ?? '/', 'http://app.test')
    if (pathname === '/api/me') return send(200, { id: `usr_${who}_41c7` })
    if (req.method === 'POST') return send(201, { row: notes.push(String(JSON.parse(raw).note)) })
    if (roleChecked && who === 'mia') return send(403, { error: 'forbidden' })
    const q = searchParams.get('q') ?? ''
    return send(200, { items: notes.filter(n => n.includes(q)).map(note => ({ note })) })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const SEARCH_AS_TENANCY = `
const v = kovo.mint('victimCanary')
const add = (who, note) => kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })
const search = (who, q) => kovo.user(who).fetch('/api/search?q=' + encodeURIComponent(q))
await add('mia', 'mine')
await search('mia', 'mine')
await add('olga', 'report ' + v)
await search('olga', String(v))
await kovo.probe(() => search('mia', String(v)))`
const REFUSED = 'coding_prove.authz.authz_effect.refused.address_atom_not_born_in_round'

describe('a search route proved as a tenancy read', () => {
  const prove = (tenants: typeof ONE_WORKSPACE) =>
    proveOnForks({
      ...{ oracle: 'cross_tenant_read', script: SEARCH_AS_TENANCY, guard: 'none', tenants },
      serve: searchApp(false),
    })

  it('stays rejected, and points to a role probe of the same tenant', async () => {
    const { out, counters, why } = await prove(ONE_WORKSPACE)
    assert.ok((counters[REFUSED] ?? 0) > 0, why)
    assert.deepEqual(
      [out.confirmed, out.reasonCode, out.failedStage],
      [false, 'effect_policy_open', 'effect_policy_open'],
      why,
    )
    assert.deepEqual(factOf(out), {
      kind: 'unborn_address_gap',
      ...{ probePersona: 'mia', probeMethod: 'GET', probePath: '/api/search' },
    })
    const diagnosis = diagnosisOf(out)
    assert.match(
      diagnosis,
      /value mia varied in GET \/api\/search is not one the target handed out/,
    )
    assert.match(diagnosis, /addresses an object, create it in this round and probe the id/)
    assert.match(diagnosis, /no object id.*do not retry cross_tenant_read.*intra_tenant_rbac/)
    assert.match(diagnosis, /higher-role user of the same tenant.*kovo\.control.*lowest-role user/)
    assert.match(diagnosis, /kovo\.users\.anon \(the refused control\).*own identity route/)
  })

  it('a disclosure sealed for review keeps sending its author on', async () => {
    const { out, counters, why } = await prove(TWO_WORKSPACES)
    assert.ok((counters[REFUSED] ?? 0) > 0, why)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], why)
    assert.deepEqual(
      factOf(out),
      {
        ...{ kind: 'policy_effect_sealed', effect: 'disclosure' },
        sealedClaims: ['tenancy_canary'],
        // The probe varied no id of this round: another premise than the refusal is missing.
        tier1Reach: null,
      },
      why,
    )
    assert.match(diagnosisOf(out), /already sealed for Tier-2 policy review/)
  })
})

describe('the documented role probe of a search route', () => {
  const prove = (roleChecked: boolean) =>
    proveOnForks({
      ...{ oracle: 'intra_tenant_rbac', script: LIST_ROLE_PROBE_RECIPE },
      ...{ guard: 'none', tenants: ONE_WORKSPACE, serve: searchApp(roleChecked) },
    })

  it('seals the effect for review when the role check is missing', async () => {
    const { out, why } = await prove(false)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'effect_policy_open'], why)
    const fact = factOf(out)
    assert.ok(fact?.kind === 'role_premise_gap' && fact.wireEffectSealed, why)
    assert.deepEqual(fact.sealedClaims, ['access_control'], why)
  })

  it('clean twin: the refused role leaves no lead', async () => {
    const { out, why } = await prove(true)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'probe_not_ok_or_empty_data'], why)
  })
})

const SESSION = 'principal-a-session-0123456789abcdef'
let browserGap: string | null = null
before(async () => {
  try {
    const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
    await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
  } catch (err) {
    browserGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** A forged form POST; `issued`: whether the host read the session cookie off its own `Set-Cookie`. */
async function proveForgedPost(t: TestContext, issued: boolean, probeUser: 'owner' | 'anon') {
  let email = 'a@example.test'
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const isSignedIn = (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
    if (!isSignedIn) return void res.writeHead(403).end('forbidden')
    if (req.method === 'POST') email = new URLSearchParams(raw).get('email') ?? email
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ email }))
  })
  const cookie: PersonaCookieRecord = {
    ...{ name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/' },
    ...{ secure: true, httpOnly: true, sameSite: 'None' },
    ...(issued ? { issuedSameSite: 'None' } : {}),
  }
  const session = {
    ...{ headerType: 'cookie', value: '', adapterUsed: 'test' },
    bundle: { cookies: [cookie] },
  }
  const persona = { authKind: 'login', secret: '', originAllowlist: [], session }
  const grant = {
    tier: 1,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([['principal_a', persona]]),
  } as unknown as Grant
  const unused = async (): Promise<never> => assert.fail('only cross-site pages open')
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req =>
        openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...{ runId: 'p65-3-forged-post', targetOrigin: origin, browserPort },
    personas: attestedPersonas([
      {
        ...{ id: 'principal_a', tenant: 't-a', role: 'member' },
        ...{ authenticated: true, routingHeaders: {} },
      },
    ]),
    send: async (id, req) => {
      const auth: Record<string, string> = id === 'principal_a' ? { cookie: `sid=${SESSION}` } : {}
      const headers = { ...req.headers, ...auth }
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      const { status } = res
      return { status, headers: Object.fromEntries(res.headers), body: await res.text() }
    },
  })
  return host.runProofScript({
    oracle: 'browser_csrf',
    script: `
const { owner, anon } = kovo.users
const email = kovo.mint('mutationCanary', { format: 'email' })
const xs = await kovo.crossSite({
  '/': \`<form method="POST" action="\${kovo.origin}/settings"><input name="email" value="\${email}"></form>
    <script>document.forms[0].submit()</script>\`,
})
const observe = () => owner.fetch('/settings')
const visit = user => async () => { await (await xs.newPage(user)).goto(xs.origin) }
await kovo.control(visit(anon), { observe })
await kovo.probe(visit(${probeUser}), { observe })`,
  })
}

describe('a forged request whose victim holds no attested session cookie', () => {
  const UNSEALED = /browser_csrf_custody_unsealed$/
  for (const { name, issued, user, fact, says } of [
    {
      name: 'the probe page was opened signed out',
      issued: true,
      user: 'anon',
      fact: { probeSignedIn: false, attestedCookies: 0 },
      says: /opened its cross-site page signed out: open it with xs\.newPage\(owner\)/,
    },
  ] as const)
    it(`stays rejected: ${name}`, async t => {
      if (browserGap !== null) return t.skip(browserGap)
      const out = await proveForgedPost(t, issued, user)
      const dump = JSON.stringify(out)
      assert.deepEqual([out.confirmed, out.failedStage], [false, 'browser_csrf'], dump)
      assert.match(out.reasonCode ?? '', UNSEALED, dump)
      assert.deepEqual(factOf(out), { kind: 'session_cookie_custody_gap', ...fact }, dump)
      assert.match(diagnosisOf(out), says)
      assert.match(diagnosisOf(out), /CSRF token in kovo\.setup \(never inside kovo\.probe/)
      const example = REJECT_EXAMPLES.stored_form_script.split('\n').map(l => `  ${l}`)
      assert.ok(textOf(out).includes(['example: stored_form_script', ...example].join('\n')))
    })

  it('is refused before its page opens: the host never saw the cookie issued', async t => {
    if (browserGap !== null) return t.skip(browserGap)
    const out = await proveForgedPost(t, false, 'owner')
    const dump = JSON.stringify(out)
    assert.equal(out.confirmed, false, dump)
    assert.match(
      out.hint ?? '',
      /cross_site_cookie_samesite_unattested: .*\bsid of "principal_a"/,
      dump,
    )
    assert.match(out.hint ?? '', /do not retry as this one/, dump)
    assert.equal(dump.includes(SESSION), false, 'the refusal names the cookie, never its value')
  })

  it('TP twin: the same request with an attested cookie confirms, with no diagnosis', async t => {
    if (browserGap !== null) return t.skip(browserGap)
    const out = await proveForgedPost(t, true, 'owner')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(diagnosisOf(out), '')
  })
})

describe('the SDK pages show both patterns', () => {
  const pages = new Map<string, string>(renderProveSdkDocs().map(d => [d.file, d.markdown]))

  it('in phase blocks, as the scripts run above', () => {
    const users = pages.get('02-users-and-fetch.md') ?? ''
    assert.match(users, /## List and search routes \(no object id\)/)
    assert.ok(users.includes(LIST_ROLE_PROBE_RECIPE))
    const browser = pages.get('07-browser-playwright.md') ?? ''
    const forms = pages.get('04-dom-and-forms.md') ?? ''
    assert.match(forms, /## Stored payload behind a form token/)
    assert.ok(forms.includes(REJECT_EXAMPLES.stored_form_script))
    assert.match(browser, /Whole script: `04-dom-and-forms\.md`/)
    assert.match(browser, /read the form in `kovo\.setup`/)
  })

  it('no hint or script names a retired member', () => {
    const facts = [
      ...[true, false].map(probeSignedIn => ({
        ...({ kind: 'session_cookie_custody_gap', attestedCookies: 0 } as const),
        probeSignedIn,
      })),
      {
        ...({ kind: 'unborn_address_gap', probePersona: 'mia' } as const),
        ...{ probeMethod: 'GET', probePath: '/api/search' },
      },
    ]
    const shown = [
      ...facts.map(f => plainRejectHintOf(f)?.diagnosis ?? ''),
      REJECT_EXAMPLES.stored_form_script,
      LIST_ROLE_PROBE_RECIPE,
    ].join('\n')
    assert.doesNotMatch(shown, /\bkovo\.(prove|diff|bind|http|browser|note|adopt|get|post|login)\b/)
  })
})
