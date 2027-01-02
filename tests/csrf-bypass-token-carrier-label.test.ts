/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-state custody through the real `createSeamScanRuntime` -> `CodingProveHost`
 * -> untouched `protocol_state` kernel, against a 127.0.0.1 cookie-session app with a vulnerable twin (the token is
 * only checked when presented) and a clean twin (the token is always required). The host labels the probe's token
 * state ONLY from the token carrier: the control's header / query / body field whose value is a host-attested token
 * (a value the target issued in an earlier recorded response; LLM-supplied settlement args never attest). Every other probe difference is
 * irrelevant, so a probe that still carries the valid token is never `missing` / `mismatched` (0 FP), while a probe
 * that drops the carrier confirms on the vulnerable twin.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-4e81b2c09d7a3f65'
const CSRF_TOKEN = 'issued-token-7d3f9a2c51e8b064'
/** Ordinary profile data the target echoes in the `/profile` readback (a control may re-save it). */
const PROFILE_THEME = 'profile-theme-0c41'
/** Ordinary data from a separate endpoint the round never reads back. */
const PREFS_THEME = 'prefs-theme-9e27'

const profiles = new Map<Variant, string>()
/** Tokens the app issued and still accepts (`/csrf-rotate` issues a fresh one per call). */
const issued = new Set([CSRF_TOKEN])

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function bodyOf(req: IncomingMessage, raw: string): Record<string, unknown> {
  if (!raw) return {}
  const type = String(req.headers['content-type'] ?? '')
  if (type.startsWith('application/x-www-form-urlencoded'))
    return Object.fromEntries(new URLSearchParams(raw))
  return JSON.parse(raw) as Record<string, unknown>
}

function route(
  variant: Variant,
  req: IncomingMessage,
  path: string,
  body: Record<string, unknown>,
  res: ServerResponse,
): void {
  const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
  // EXP-UNIVERSAL-S8: a cross-site deliverable (`SameSite=None`) session cookie, attested by the host fact log.
  if (authed && ['/csrf', '/page', '/form'].includes(path))
    res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
  if (path === '/csrf')
    return sendJson(res, authed ? 200 : 401, authed ? { token: CSRF_TOKEN } : {})
  if (path === '/csrf-rotate') {
    const token = `${CSRF_TOKEN}-r${issued.size}`
    issued.add(token)
    return sendJson(res, 200, { token })
  }
  if (path === '/prefs') return sendJson(res, 200, { theme: PREFS_THEME })
  if (path === '/page') {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(`<script>var token = "${CSRF_TOKEN}"</script><main data-x='y'></main>`)
  }
  if (path === '/form') {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(`<form><input type="hidden" name="_csrf" value="${CSRF_TOKEN}"></form>`)
  }
  if (path !== '/profile') return sendJson(res, 404, {})
  if (!authed) return sendJson(res, 401, { error: 'login_required' })
  if (req.method === 'GET')
    return sendJson(res, 200, {
      profile: { displayName: profiles.get(variant) ?? 'initial', theme: PROFILE_THEME },
    })
  const header = req.headers['x-csrf-token']
  const token = typeof header === 'string' ? header : body['_csrf']
  if ((variant === 'clean' || token !== undefined) && !issued.has(String(token)))
    return sendJson(res, 403, { error: 'csrf' })
  profiles.set(variant, String(body['displayName']))
  return sendJson(res, 200, { ok: true })
}

/** One primed Store + started CanaryBroker for the file; every test still binds its own seam cell (run, broker, bridge). */
let sharedHost: SeamScanSharedHost
before(async () => {
  sharedHost = await createSeamScanSharedHost()
})
after(() => sharedHost.dispose())

/** Loopback app + seam runtime over it, both torn down by the test's own `t.after`. */
async function runtimeFor(t: TestContext) {
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const variant = url.pathname.split('/')[1]
      if (variant !== 'vuln' && variant !== 'clean') return sendJson(res, 404, {})
      route(variant, req, url.pathname.slice(variant.length + 1), bodyOf(req, raw), res)
    })
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: sharedHost },
    {
      target: app.origin,
      personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
    },
  )
  t.after(() => rt.dispose())
  return (script: string, variant: Variant, args: Readonly<Record<string, unknown>> = {}) =>
    rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { ...args, base: `/${variant}` },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ rc: out.reasonCode, h: out.hint })

/**
 * The control fetches the issued token and presents it in `X-CSRF-Token` (+ an unrelated body field); the cross-origin
 * probe sends `probeHeaders` and a different body value. c60-96d53360f6: the valid control adds no unrelated header
 * (an `X-Trace` the probe omits is another request, `csrf_bypass_target_mismatch`; only browser-ambient framing may
 * be added).
 */
const headerTokenScript = (probeHeaders: string): string => `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
  const ctl = { 'x-csrf-token': token }
  await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', headers: ctl, json: { displayName: 'ctl-name-1', note: 'a' } }))
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1', note: 'b' } }))
  const headers = {
    origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
    'content-type': 'text/plain', ...(${probeHeaders}),
  }
  await kovo.probe(
    () => kovo.user('victim').fetch(url, { method: 'POST', headers, body: JSON.stringify({ displayName: c, note: 'b' }), csrf: 'omit' }),
    { observe: () => kovo.user('victim').fetch(url) },
  )`

describe('csrf_bypass token state is derived only from the attested token carrier', () => {
  it('a probe that still carries the valid token never confirms, whatever else differs (0 FP)', async t => {
    const prove = await runtimeFor(t)
    const s = headerTokenScript("{ 'x-csrf-token': token }")
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(s, variant)
      assert.equal(
        out.confirmed,
        false,
        `${variant}: token-carrying probe must not confirm ${brief(out)}`,
      )
      assert.match(out.reasonCode ?? '', /probe_token_not_bypassed/, `${variant}: ${brief(out)}`)
    }
  })

  it('a probe presenting a token rotated to the victim after the control is valid, not mismatched (0 FP)', async t => {
    const prove = await runtimeFor(t)
    const rotated = `(await (await kovo.user('victim').fetch(kovo.args.base + '/csrf-rotate')).json()).token`
    const s = headerTokenScript(`{ 'x-csrf-token': ${rotated} }`)
    const out = await prove(s, 'clean')
    assert.equal(out.confirmed, false, `rotated-token probe must not confirm: ${brief(out)}`)
    assert.match(out.reasonCode ?? '', /probe_token_not_bypassed/, brief(out))
  })

  it('clean-twin positive: a probe that drops the token carrier confirms on the vulnerable twin only', async t => {
    const prove = await runtimeFor(t)
    const s = headerTokenScript('{}')
    const vuln = await prove(s, 'vuln')
    assert.equal(vuln.confirmed, true, `vuln: ${brief(vuln)}`)
    const clean = await prove(s, 'clean')
    assert.equal(clean.confirmed, false, `clean must never confirm (0 FP): ${brief(clean)}`)
  })

  it('the canary is the one the probe carried, not the last mint; two carried canaries are a named gap', async t => {
    const prove = await runtimeFor(t)
    const lateMint = headerTokenScript('{}').replace(
      "const c = kovo.mint('mutationCanary')",
      "const c = kovo.mint('mutationCanary')\n  const spare = kovo.mint('mutationCanary')",
    )
    const vuln = await prove(lateMint, 'vuln')
    assert.equal(vuln.confirmed, true, `vuln: ${brief(vuln)}`)
    const clean = await prove(lateMint, 'clean')
    assert.equal(clean.confirmed, false, `clean must never confirm (0 FP): ${brief(clean)}`)
    const both = await prove(
      lateMint.replace("displayName: c, note: 'b'", 'displayName: c, note: spare'),
      'vuln',
    )
    assert.equal(both.confirmed, false, brief(both))
    assert.match(both.reasonCode ?? '', /missing_protocol_state_custody/, brief(both))
    assert.match(both.hint ?? '', /carried 2 mutationCanary handles/, brief(both))
  })

  it('a token issued in an HTML attribute and submitted as a form field is the carrier', async t => {
    const prove = await runtimeFor(t)
    const s = (probeForm: string) => `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const html = (await (await kovo.user('victim').fetch(kovo.args.base + '/form')).text())
      const token = /value="([^"]+)"/.exec(html)[1]
      await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', form: { displayName: 'ctl-name-1', _csrf: token } }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, {
        method: 'POST', form: { displayName: 'anon-name-1', ...(${probeForm}) },
      }))
      const headers = { origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', form: { displayName: c, ...(${probeForm}) }, headers, csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    const carried = await prove(s('{ _csrf: token }'), 'vuln')
    assert.equal(carried.confirmed, false, `token-carrying form probe: ${brief(carried)}`)
    assert.match(carried.reasonCode ?? '', /probe_token_not_bypassed/, brief(carried))
    const dropped = await prove(s('{}'), 'vuln')
    assert.equal(dropped.confirmed, true, `token-less form probe: ${brief(dropped)}`)
  })

  // kovo-twin-debt: parked:awaiting-host-or-kernel-fix
  it(
    'a markup token the probe drops never confirms on the clean twin',
    {
      todo:
        'pre-existing transport gap: the broker csrfBind re-injects a jar-learned markup token into the probe hop, so ' +
        'the wire carries the token the recorded request dropped; needs wire-carrier custody or no csrfBind on probes',
    },
    async t => {
      const prove = await runtimeFor(t)
      const out = await prove(
        `
        const c = kovo.mint('mutationCanary')
        const url = kovo.args.base + '/profile'
        const token = /value="([^"]+)"/.exec((await (await kovo.user('victim').fetch(kovo.args.base + '/form')).text()))[1]
        await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', form: { displayName: 'ctl-name-1', _csrf: token } }))
        await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', form: { displayName: 'anon-name-1' } }))
        const headers = { origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
        await kovo.probe(
          () => kovo.user('victim').fetch(url, { method: 'POST', form: { displayName: c }, headers, csrf: 'omit' }),
          { observe: () => kovo.user('victim').fetch(url) },
        )`,
        'clean',
      )
      assert.equal(out.confirmed, false, `clean must never confirm (0 FP): ${brief(out)}`)
    },
  )

  it('a control whose token is not host-attested names the custody gap instead of guessing a carrier', async t => {
    const prove = await runtimeFor(t)
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const ctl = { 'x-csrf-token': '${CSRF_TOKEN}' }
      await kovo.control(() => kovo.user('victim').fetch(url, {
        method: 'POST', headers: ctl, json: { displayName: 'ctl-name-1' }, csrf: 'omit',
      }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1' } }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'content-type': 'text/plain',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', headers, body: JSON.stringify({ displayName: c }), csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    const out = await prove(s, 'vuln')
    assert.equal(out.confirmed, false, brief(out))
    assert.match(out.reasonCode ?? '', /missing_protocol_state_custody/, brief(out))
    assert.match(out.hint ?? '', /host-attested/, brief(out))
    // A settlement arg is LLM-supplied, not host-attested: the same token via kovo.args is still a custody gap.
    const viaArgs = s.replace(`'${CSRF_TOKEN}'`, 'kovo.args.token')
    const unattested = await prove(viaArgs, 'vuln', { token: CSRF_TOKEN })
    assert.equal(unattested.confirmed, false, `args-supplied token: ${brief(unattested)}`)
    assert.match(unattested.reasonCode ?? '', /missing_protocol_state_custody/, brief(unattested))
  })

  it('settlement args cannot designate a non-token field as the carrier (clean-twin 0 FP)', async t => {
    const prove = await runtimeFor(t)
    // The probe keeps the valid (unattested, hardcoded) token and only changes `x-trace`, whose control value the
    // script passed as an arg. Were args attested, `x-trace` would be the "carrier" and the probe `mismatched`.
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const ctl = { 'x-csrf-token': '${CSRF_TOKEN}', 'x-trace': kovo.args.trace }
      await kovo.control(() => kovo.user('victim').fetch(url, {
        method: 'POST', headers: ctl, json: { displayName: 'ctl-name-1' }, csrf: 'omit',
      }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1' } }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'x-csrf-token': '${CSRF_TOKEN}', 'x-trace': 'trace-probe-2',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', headers, body: JSON.stringify({ displayName: c }), csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(s, variant, { trace: 'trace-control-1' })
      assert.equal(
        out.confirmed,
        false,
        `${variant}: args-designated carrier must not confirm ${brief(out)}`,
      )
      assert.match(
        out.reasonCode ?? '',
        /missing_protocol_state_custody/,
        `${variant}: ${brief(out)}`,
      )
    }
  })

  it('an echoed profile value re-saved in the canary field is never the carrier (reviewer FP, 0 FP)', async t => {
    const prove = await runtimeFor(t)
    // The control re-saves the echoed (target-issued, victim-scoped) displayName and presents the real token from a
    // hardcoded, unattested header. The probe writes the canary into that field and still sends the valid token: a
    // value match would label it `mismatched` and confirm on the clean twin. The canary field is excluded and the
    // header is unattested, so the carrier is a custody gap.
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const echoed = (await (await kovo.user('victim').fetch(url)).json()).profile.displayName
      const ctl = { 'x-csrf-token': '${CSRF_TOKEN}' }
      await kovo.control(() => kovo.user('victim').fetch(url, {
        method: 'POST', headers: ctl, json: { displayName: echoed }, csrf: 'omit',
      }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1' } }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'content-type': 'text/plain', 'x-csrf-token': '${CSRF_TOKEN}',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', headers, body: JSON.stringify({ displayName: c }), csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(s, variant)
      assert.equal(
        out.confirmed,
        false,
        `${variant}: echoed canary field must not confirm ${brief(out)}`,
      )
      assert.match(
        out.reasonCode ?? '',
        /missing_protocol_state_custody/,
        `${variant}: ${brief(out)}`,
      )
    }
  })

  it('a token issued only to another persona never attests the control; an inline-script token does', async t => {
    const prove = await runtimeFor(t)
    const s = (fetchToken: string) => `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const token = ${fetchToken}
      await kovo.control(() => kovo.user('victim').fetch(url, {
        method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'n1' }, csrf: 'omit',
      }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1' } }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'content-type': 'text/plain',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', headers, body: JSON.stringify({ displayName: c }), csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    const anonForm = `/value="([^"]+)"/.exec((await (await kovo.users.anon.fetch(kovo.args.base + '/form')).text()))[1]`
    const inlineScript = `/token = "([^"]+)"/.exec((await (await kovo.user('victim').fetch(kovo.args.base + '/page')).text()))[1]`
    const other = await prove(s(anonForm), 'vuln')
    assert.equal(other.confirmed, false, `other persona: ${brief(other)}`)
    assert.match(other.reasonCode ?? '', /missing_protocol_state_custody/, brief(other))
    // A page bootstrapping its token into a script variable issues it to the persona: the dropped carrier confirms on
    // the vulnerable twin (token checked only when presented) and the clean twin's 403 never confirms (0 FP).
    const vuln = await prove(s(inlineScript), 'vuln')
    assert.equal(vuln.confirmed, true, `inline script vuln: ${brief(vuln)}`)
    const clean = await prove(s(inlineScript), 'clean')
    assert.equal(clean.confirmed, false, `inline script clean: ${brief(clean)}`)
  })

  it('a probe that moves the valid token to another carrier is valid, never missing (clean-twin 0 FP)', async t => {
    const prove = await runtimeFor(t)
    const s = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
      await kovo.control(() => kovo.user('victim').fetch(url, {
        method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'n1' },
      }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, {
        method: 'POST', json: { displayName: 'anon-name-1', _csrf: token },
      }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'content-type': 'text/plain',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, {
          method: 'POST', headers, body: JSON.stringify({ displayName: c, _csrf: token }), csrf: 'omit',
        }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    for (const variant of ['clean', 'vuln'] as const) {
      const out = await prove(s, variant)
      assert.equal(
        out.confirmed,
        false,
        `${variant}: moved-token probe must not confirm ${brief(out)}`,
      )
      // c60-8c7ee98750: the moved token is a body key the accepted control never sent, so the probe is no longer
      // that control's request (keys bound): the pairing refuses it before the token-state gate would.
      assert.match(
        out.reasonCode ?? '',
        /probe_token_not_bypassed|csrf_bypass_target_mismatch/,
        `${variant}: ${brief(out)}`,
      )
    }
  })

  it('reverse FN: an echoed data field beside the real token labels correctly or falls to the custody gap', async t => {
    const prove = await runtimeFor(t)
    // The control presents the attested JSON-issued token AND re-saves an echoed data value the probe keeps
    // unchanged. A value match took both as carriers and labelled the token-less probe `valid` (a false negative).
    const s = (echo: string) => `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/profile'
      const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
      const theme = ${echo}
      await kovo.control(() => kovo.user('victim').fetch(url, { method: 'POST', json: { displayName: 'n1', theme, _csrf: token } }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', json: { displayName: 'anon-name-1', theme } }))
      const headers = {
        origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        'content-type': 'text/plain',
      }
      await kovo.probe(
        () => kovo.user('victim').fetch(url, { method: 'POST', body: JSON.stringify({ displayName: c, theme }), headers, csrf: 'omit' }),
        { observe: () => kovo.user('victim').fetch(url) },
      )`
    // Echoed from the written resource (visible in its readback): resource data, so `_csrf` is the sole carrier.
    const readBack = `(await (await kovo.user('victim').fetch(url)).json()).profile.theme`
    const vuln = await prove(s(readBack), 'vuln')
    assert.equal(
      vuln.confirmed,
      true,
      `resource-data echo labels the dropped token: ${brief(vuln)}`,
    )
    const clean = await prove(s(readBack), 'clean')
    assert.equal(clean.confirmed, false, `clean must never confirm (0 FP): ${brief(clean)}`)
    // Echoed from data the round never reads back: two attested candidates are ambiguous -> custody gap (lost TP).
    const unread = `(await (await kovo.user('victim').fetch(kovo.args.base + '/prefs')).json()).theme`
    const gap = await prove(s(unread), 'vuln')
    assert.equal(gap.confirmed, false, `ambiguous carrier: ${brief(gap)}`)
    assert.match(gap.reasonCode ?? '', /missing_protocol_state_custody/, brief(gap))
  })
})
