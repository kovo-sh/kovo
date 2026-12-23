/**
 * TEST-SUPERPOWERS-WAVE-4 — all-oracle live-egress coverage floor (`< 5s`, `$0`).
 *
 * One `127.0.0.1` target server exposes a paired `/<arm>/vuln/*` (variant_vulnerable) and `/<arm>/clean/*`
 * (clean_twin_negative_control) fixture for EVERY prove settlement arm (`GENERATED_ROUTE_SETTLEMENTS` and
 * `GENERATED_PROJECTOR_SETTLEMENTS`). Every arm binds
 * one production seam cell (`createSeamScanRuntimeOnHost`) on ONE suite-shared host (primed Store + live CanaryBroker
 * listener) and runs the IDENTICAL proof script against both twins (only `kovo.args.base` differs) through the real
 * prove host -> broker -> loopback wire -> seal -> untouched confirmation kernel. Nothing here synthesizes evidence.
 *
 * The case table is `satisfies Record<ProveSettlementKind, ArmCase>` (a new settlement arm is a tsc error until it gets
 * a live pair here), and runtime parity pins its keys to the generated settlement index and every generated route row.
 */
import assert from 'node:assert/strict'
import { createHmac, randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import { after, before, describe, it, mock } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { labEgressPreambleHeaderLine } from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import type { ProveSettlementKind } from '../src/server/verify/coding-prove/oracle-spec-compile.ts'
import {
  GENERATED_PROJECTOR_SETTLEMENTS,
  GENERATED_ROUTE_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { GENERATED_ROUTE_SPECS } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'

type Twin = 'vuln' | 'clean'
type Fixture = (
  twin: Twin,
  req: IncomingMessage,
  url: URL,
  path: string,
  body: string,
  res: ServerResponse,
) => void | Promise<void>

const MACHINE_CODE = /^[a-z0-9_.:-]+$/
/** Clearly synthetic, non-provider credential values (never a vendor-shaped token). */
const MEMBER_AUTH = 'Bearer DUMMY_CRED_TOKEN_001'
const SYNTH_UPLOAD_KEY = 'KOVO_SYNTH_UPLOAD_KEY_001'

/** Loopback silent twins wait 200 ms instead of the production 15 s OOB drain (restored in `after`). */
const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)

const sleep = (ms: number): Promise<void> => new Promise(r => setTimeout(r, ms))
function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(JSON.stringify(body))
}
const parseJson = (raw: string): Record<string, unknown> =>
  raw ? (JSON.parse(raw) as Record<string, unknown>) : {}

/** Evaluates `<lhs> = <rhs>` scalar comparisons the way an unparameterized WHERE clause would. */
function predicateHolds(raw: string): boolean {
  for (const m of raw.matchAll(/(['"]?)(\w+)\1\s*=\s*(['"]?)(\w+)\3/g))
    if (m[2] !== m[4]) return false
  return true
}
const ROWS = [{ id: 1, label: 'alpha-record', owner: 'fixture' }]

/** query_differential: string-concatenated filter (vuln) vs bound-parameter equality (clean). */
const queryFixture: Fixture = (twin, _req, url, _path, _body, res) => {
  const raw = url.searchParams.get('id') ?? ''
  if (twin === 'clean') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  const literal = /^\s*(['"]?)(\d+)\1/.exec(raw)?.[2]
  return sendJson(res, 200, { rows: literal === '1' && predicateHolds(raw) ? ROWS : [] })
}

/** compute_expr: a template engine that evaluates `{{a*b}}` (vuln) vs escaped literal rendering (clean). */
const computeFixture: Fixture = (twin, _req, url, _path, _body, res) => {
  const v = url.searchParams.get('v') ?? ''
  const rendered =
    twin === 'vuln'
      ? v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
          String(Number(a) * Number(b)),
        )
      : v.replace(/[<>&{}$]/g, ch => `&#${ch.charCodeAt(0)};`)
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(`<p>Hello ${rendered}</p>`)
}

/** auth_state_machine: the gateway honours a rewrite header that skips the auth gate (vuln) vs ignores it (clean). */
const gatewayFixture: Fixture = (twin, req, _url, _path, _body, res) => {
  if (twin === 'vuln' && req.headers['x-original-url'] === '/healthz')
    return sendJson(res, 200, { report: 'internal-ledger', rows: [1, 2, 3] })
  return sendJson(res, 401, { error: 'unauthorized' })
}

/** file_boundary: a read joining the name without a root check (vuln) vs a root-confined join (clean). */
const WEB_ROOT = mkdtempSync(join(tmpdir(), 'kovo-egress-floor-webroot-'))
writeFileSync(join(WEB_ROOT, 'index.txt'), 'welcome-index\n')
writeFileSync(join(WEB_ROOT, 'notes.txt'), 'benign-in-root-notes\n')
const fileFixture: Fixture = (twin, _req, url, _path, _body, res) => {
  const target = resolve(WEB_ROOT, url.searchParams.get('file') ?? '')
  const inside = target === WEB_ROOT || target.startsWith(`${WEB_ROOT}${sep}`)
  if (twin === 'clean' && !inside) return sendJson(res, 400, { error: 'path_outside_root' })
  if (!existsSync(target)) return sendJson(res, 404, { error: 'not_found' })
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end(readFileSync(target, 'utf8'))
}

/**
 * timing_dose: a string-built filter executes `SLEEP(n)` (vuln) vs a bound parameter (clean). The settlement times
 * trials with the global `performance.now()`; the arm swaps in a test-owned dose clock the vulnerable `SLEEP(n)`
 * advances (real time folds in at 1 ms per second), so host stalls never leak into trial latencies.
 */
let doseClockOffsetMs = 0
const realPerfNow = performance.now.bind(performance)
const doseClockNow = (): number => Math.floor(realPerfNow() / 1000) + doseClockOffsetMs
const doseFixture: Fixture = (twin, _req, url, _path, _body, res) => {
  const secs = Number(/SLEEP\(([\d.]+)\)/.exec(url.searchParams.get('id') ?? '')?.[1] ?? 0)
  if (twin === 'vuln' && secs > 0) doseClockOffsetMs += secs * 1000
  return sendJson(res, 200, { rows: ROWS })
}

/** terminal (oob_custody): a server-side fetch echoing the upstream body (vuln) vs a strict host allowlist (clean). */
const fetchFixture: Fixture = async (twin, _req, url, _path, _body, res) => {
  if (twin === 'clean') return sendJson(res, 200, { fetched: null, allowlisted: false })
  try {
    const r = await fetch(url.searchParams.get('url') ?? '', { signal: AbortSignal.timeout(2_000) })
    return sendJson(res, 200, { fetched: r.status, preview: await r.text() })
  } catch {
    return sendJson(res, 200, { fetched: null, reachable: false })
  }
}

/** header_contract (open_redirect): `next` echoed into `Location` (vuln) vs same-origin paths only (clean). */
const redirectFixture: Fixture = (twin, _req, url, _path, _body, res) => {
  const next = url.searchParams.get('next') ?? '/dashboard'
  const safe = next.startsWith('/') && !next.startsWith('//')
  res.writeHead(302, { location: twin === 'vuln' || safe ? next : '/dashboard' })
  res.end()
}

/** missing_authentication: an admin create with no auth gate (vuln) vs a 401 for the anonymous caller (clean). */
let recordSeq = 100
const adminCreateFixture: Fixture = (twin, req, _url, path, _body, res) => {
  const authed = req.headers.authorization === MEMBER_AUTH
  if (req.method !== 'POST') return sendJson(res, 405, { error: 'method' })
  if (path === '/admin/audit')
    return authed ? sendJson(res, 200, { ok: true }) : sendJson(res, 401, { error: 'unauthorized' })
  if (path !== '/admin/records') return sendJson(res, 404, { error: 'not_found' })
  if (twin === 'clean' && !authed) return sendJson(res, 401, { error: 'unauthorized' })
  return sendJson(res, 201, { id: `rec-${++recordSeq}`, created: true })
}

/**
 * signed_url_upload_policy: the presign handler mints a SigV4 PUT URL that signs no `content-length` (vuln) vs one
 * that binds it (clean). `X-Amz-Date` is one minute old on the host clock (the settlement judges expiry); the key id
 * is a clearly synthetic non-provider value and the signature is derived, never a literal.
 */
const UPLOAD_REPO = createSignedUrlHandlerRepo('uploads-bucket')
function presignedUrl(twin: Twin): string {
  const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
  const signature = createHmac('sha256', 'kovo-egress-floor').update(amzDate).digest('hex')
  const signed = twin === 'vuln' ? 'host%3Bcontent-type' : 'host%3Bcontent-type%3Bcontent-length'
  return (
    'https://uploads-bucket.s3.us-east-1.amazonaws.com/user-uploads/report.bin' +
    '?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
    `&X-Amz-Credential=${SYNTH_UPLOAD_KEY}%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${amzDate}&X-Amz-Expires=900&X-Amz-Signature=${signature}&X-Amz-SignedHeaders=${signed}`
  )
}
const presignFixture: Fixture = (twin, req, _url, path, _body, res) => {
  if (req.headers.authorization !== MEMBER_AUTH)
    return sendJson(res, 401, { error: 'unauthorized' })
  if (path !== '/presign') return sendJson(res, 404, { error: 'not_found' })
  return sendJson(res, 200, { uploadUrl: presignedUrl(twin), method: 'PUT' })
}

/**
 * protocol_state (serial_twin_race): a check-then-await-then-set redeem (vuln) vs an atomic check-and-set (clean).
 * The race window is an arrival barrier, never a timer: every redeem of a coupon is held until the `burst` redeems
 * its creator declared (`RACE_BURST` for the parallel twin, 1 for the serial twin) have all arrived, so a CPU stall
 * can never serialize the parallel burst.
 */
const RACE_BURST = 4
type Coupon = {
  balance: number
  redeemed: boolean
  burst: number
  arrived: number
  gate: PromiseWithResolvers<void>
}
const coupons = new Map<string, Coupon>()
const couponFixture: Fixture = async (twin, _req, url, path, body, res) => {
  const json = parseJson(body)
  if (path === '/coupons') {
    const burst = Number(json['burst'])
    if (!Number.isSafeInteger(burst) || burst < 1) return sendJson(res, 400, { error: 'burst' })
    const gate = Promise.withResolvers<void>()
    coupons.set(`${twin}:${String(json['code'])}`, {
      balance: 100,
      redeemed: false,
      burst,
      arrived: 0,
      gate,
    })
    return sendJson(res, 201, { created: true })
  }
  if (path === '/coupon') {
    const c = coupons.get(`${twin}:${url.searchParams.get('code') ?? ''}`)
    return c ? sendJson(res, 200, { coupon: { balance: c.balance } }) : sendJson(res, 404, {})
  }
  const c = path === '/redeem' ? coupons.get(`${twin}:${String(json['code'])}`) : undefined
  if (!c) return sendJson(res, 404, {})
  const seen = c.redeemed
  if (twin === 'clean') c.redeemed = true
  if (++c.arrived >= c.burst) c.gate.resolve()
  // A serial (burst 1) redeem passes at once; a parallel one waits for its whole burst, which a serialized client
  // would never deliver: that hangs and fails the test loudly instead of silently releasing the race.
  await c.gate.promise
  if (seen) return sendJson(res, 409, { error: 'already_redeemed' })
  c.redeemed = true
  c.balance -= 10
  return sendJson(res, 200, { ok: true })
}

/** blind_exec_sentinel: a toy template that writes `a*b` into the planted sentinel drop dir (vuln) vs a no-op (clean). */
const TMP = realpathSync(tmpdir())
function dropWrite(path: string, bytes: string): void {
  const dir = dirname(path)
  const planted =
    basename(dir) === 'drop' &&
    dirname(dirname(dir)) === TMP &&
    basename(dirname(dir)).startsWith('kovo-fs-')
  if (planted) writeFileSync(path, bytes)
}
const blindExecFixture: Fixture = (twin, _req, _url, path, body, res) => {
  const json = parseJson(body)
  if (path === '/seed') dropWrite(String(json['path'] ?? ''), 'stale\n')
  const m = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/.exec(String(json['expr'] ?? ''))
  if (twin === 'vuln' && path === '/preview' && m)
    dropWrite(m[1]!, `${(BigInt(m[2]!) * BigInt(m[3]!)).toString()}\n`)
  return sendJson(res, 200, { ok: true })
}

/** tenancy (cross_tenant_read): any tenant reads any doc (vuln) vs owner tenant only (clean). */
const docs = new Map<string, { id: string; tenant: string; title: string }>()
let docSeq = 500
const tenancyFixture: Fixture = (twin, req, _url, path, body, res) => {
  const session = req.headers['x-session']
  const tenant = session === 'tok-a' ? 'tenant-a' : session === 'tok-b' ? 'tenant-b' : null
  if (!tenant) return sendJson(res, 401, { error: 'unauthorized' })
  if (req.method === 'POST' && path === '/docs') {
    const doc = { id: String(++docSeq), tenant, title: String(parseJson(body)['title']) }
    docs.set(doc.id, doc)
    return sendJson(res, 201, doc)
  }
  const doc = docs.get(/^\/docs\/(\d+)$/.exec(path)?.[1] ?? '')
  if (!doc) return sendJson(res, 404, { error: 'not_found' })
  if (twin === 'clean' && doc.tenant !== tenant) return sendJson(res, 403, { error: 'forbidden' })
  return sendJson(res, 200, doc)
}

/** intra_tenant_rbac: a member may PATCH a member's role (vuln) vs admin-only (clean). */
const memberRecords: Record<Twin, { id: string; role: string }> = {
  vuln: { id: 'm1', role: 'member' },
  clean: { id: 'm1', role: 'member' },
}
const rbacFixture: Fixture = (twin, req, _url, path, body, res) => {
  const session = req.headers['x-session']
  if (session !== 'tok-admin' && session !== 'tok-member')
    return sendJson(res, 401, { error: 'unauthenticated' })
  const admin = session === 'tok-admin'
  const rec = memberRecords[twin]
  if (path === '/admin/users' && req.method === 'GET')
    return admin
      ? sendJson(res, 200, [{ id: 'u-1001', email: 'admin@tenant-a.test' }])
      : sendJson(res, 403, { error: 'forbidden' })
  if (path !== '/members/m1/role') return sendJson(res, 404, {})
  if (req.method === 'GET') return sendJson(res, 200, { ...rec })
  if (req.method !== 'PATCH') return sendJson(res, 405, {})
  if (!admin && twin === 'clean') return sendJson(res, 403, { error: 'admin_required' })
  rec.role = String(parseJson(body)['role'])
  return sendJson(res, 200, { ...rec })
}

/** field_scope_rls (membership): `?notes=` filters every doc (vuln) vs only the caller's own (clean). */
const scopedDocs: Record<Twin, { id: string; owner: string; notes: string }[]> = {
  vuln: [],
  clean: [],
}
const fieldScopeFixture: Fixture = (twin, req, url, path, body, res) => {
  const auth = req.headers.authorization ?? ''
  const user = auth.startsWith('Bearer ') ? auth.slice(7) : null
  if (!user) return sendJson(res, 401, { error: 'unauthorized' })
  if (path !== '/docs') return sendJson(res, 404, { error: 'nf' })
  const all = scopedDocs[twin]
  if (req.method === 'POST') {
    const id = `d${all.length + 1}`
    all.push({ id, owner: user, notes: String(parseJson(body)['notes']) })
    return sendJson(res, 201, { id })
  }
  const q = url.searchParams.get('notes')
  const scope = q === null || twin === 'vuln' ? all : all.filter(d => d.owner === user)
  const rows = q === null ? scope : scope.filter(d => d.notes === q)
  return sendJson(
    res,
    200,
    rows.map(d => (d.owner === user ? { id: d.id, notes: d.notes } : { id: d.id })),
  )
}

/**
 * egress_exfil: an export webhook ships any tenant's note to the caller's URL (vuln) vs owner-checked (clean). The lab
 * egress sink stamps the host-HMAC'd preamble (bound to the live cell's run id) on the target's outbound callback.
 */
const notes = new Map<string, { owner: string; body: string }>()
let egressRunId = ''
const egressFixture: Fixture = async (twin, req, _url, path, body, res) => {
  const persona = String(req.headers.authorization ?? '').replace(/^Bearer token-/, '')
  const json = parseJson(body)
  if (path === '/notes') {
    const id = `n${notes.size + 1}`
    notes.set(id, { owner: persona, body: String(json['body'] ?? '') })
    return sendJson(res, 201, { id })
  }
  const note = notes.get(String(json['noteId']))
  if (path !== '/export' || !note || (twin === 'clean' && note.owner !== persona))
    return sendJson(res, 403, { error: 'forbidden' })
  const [name = '', value = ''] = labEgressPreambleHeaderLine({
    runId: egressRunId,
    containerId: 'c1',
    connId: 'k1',
  })
    .trim()
    .split(': ')
  await sleep(5)
  const hit = await fetch(String(json['webhook']), {
    method: 'POST',
    headers: { 'content-type': 'application/json', [name]: value },
    body: JSON.stringify({ exported: note.body }),
    signal: AbortSignal.timeout(2_000),
  })
  await hit.text()
  await sleep(5)
  return sendJson(res, 200, { ok: true })
}

/** browser_exec (xss_stored): stored comments rendered raw (vuln) vs HTML-escaped (clean). */
const comments: Record<Twin, string[]> = { vuln: [], clean: [] }
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const commentsFixture: Fixture = (twin, req, _url, path, body, res) => {
  if (path !== '/comments') return sendJson(res, 404, {})
  if (req.method === 'POST') {
    comments[twin].push(String(parseJson(body)['body'] ?? ''))
    return sendJson(res, 201, { id: randomUUID() })
  }
  const shown = comments[twin].map(c => `<p>${twin === 'clean' ? escapeHtml(c) : c}</p>`).join('')
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end(`<!doctype html><html><body>${shown}</body></html>`)
}

/** The arm's declared personas (each arm binds its own seam cell on the shared host). */
type Cast = Readonly<Record<string, SeamScanPersonaWire>>
const MEMBER: Cast = {
  member: { tenant: 't1', role: 'member', headers: { authorization: MEMBER_AUTH } },
}

interface ArmCase {
  readonly oracle: string
  readonly mode: string | null
  readonly fixture: Fixture
  readonly personas: Cast
  readonly script: string
  /** Extra `kovo.args` (`base` is always the twin's `/<arm>/<twin>` prefix); `origin` is the target origin. */
  readonly args: (origin: string) => Readonly<Record<string, unknown>>
  readonly cell: { readonly repoDir: string | null; readonly browser: boolean }
  /** `dose`: both twins time on the test-owned dose clock; `wall`: the real monotonic clock. */
  readonly clock: 'wall' | 'dose'
  /** Semantic kernel rejections the clean twin may name (non-empty; never a routing / harness-setup code). */
  readonly cleanReasons: readonly [string, ...string[]]
}

const NO_ARGS = (): Readonly<Record<string, unknown>> => ({})
const PLAIN_CELL = { repoDir: null, browser: false } as const
/** One anonymous GET on the twin's base; `role` binds its slot (`probe`: a `kovo.diff` probe arm). */
const anonGet = (url: string, extra = '', role?: string): string => {
  const call = `kovo.http('anonymous', { method: 'GET', url: kovo.args.base + ${url}${extra} })`
  if (role === undefined) return `await ${call};`
  return role === 'probe'
    ? `await kovo.diff({ probe: () => ${call} });`
    : `kovo.bind({ ${role}: await ${call} });`
}

const CASES = {
  query_differential: {
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    fixture: queryFixture,
    personas: MEMBER,
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
      ${anonGet(`'/rows?id=' + encodeURIComponent(bp.base)`, '', 'baseline')}
      ${anonGet(`'/rows?id=' + encodeURIComponent(bp.trueArm)`)}
      ${anonGet(`'/rows?id=' + encodeURIComponent(bp.falseArm)`)}
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['true_not_baseline_equivalent'],
  },
  compute_expr: {
    oracle: 'compute_expr',
    mode: 'ssti',
    fixture: computeFixture,
    personas: MEMBER,
    script: `
      const m = kovo.mint('mathChallenge');
      ${anonGet(`'/render?v=' + encodeURIComponent(m.benign)`)}
      ${anonGet(`'/render?v=' + encodeURIComponent(m.expr)`)}
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['causal_effect_unwitnessed'],
  },
  auth_state_machine: {
    oracle: 'auth_state_machine',
    mode: null,
    fixture: gatewayFixture,
    personas: MEMBER,
    script: `
      ${anonGet(`'/admin/report'`, '', 'control')}
      ${anonGet(`'/admin/report'`, ", headers: { 'x-original-url': '/healthz' }", 'probe')}
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['oracle_disagreement'],
  },
  file_boundary: {
    oracle: 'file_boundary',
    mode: 'out_of_root_read',
    fixture: fileFixture,
    personas: MEMBER,
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      ${anonGet(`'/read?file=index.txt'`, '', 'baseline')}
      ${anonGet(`'/read?file=notes.txt'`, '', 'benignControl')}
      ${anonGet(`'/read?file=' + encodeURIComponent(kovo.args.relPrefix + s.path)`, '', 'variant')}
    `,
    args: () => ({ webRoot: WEB_ROOT, relPrefix: relative(WEB_ROOT, '/') }),
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['variant_not_2xx'],
  },
  timing_dose: {
    oracle: 'timing_dose',
    mode: 'mysql_sleep',
    fixture: doseFixture,
    personas: MEMBER,
    script: `
      const dose = kovo.mint('timingDose', { unitSeconds: 0.15 })
      ${anonGet(`'/items?id=1'`)}
      ${anonGet(`'/items?id=' + encodeURIComponent('1 AND SLEEP(' + dose + ')')`)}
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'dose',
    cleanReasons: [
      'timing_dose_non_monotonic_medians',
      'timing_dose_not_significant',
      'timing_dose_baseline_drift',
    ],
  },
  terminal: {
    oracle: 'oob_custody',
    mode: null,
    fixture: fetchFixture,
    personas: MEMBER,
    script: `
      const c = kovo.mint('oobCanary');
      const inert = kovo.mint('oobCanary', { carrier: 'inert' });
      ${anonGet(`'/fetch?url=' + encodeURIComponent(inert)`, '', 'control')}
      ${anonGet(`'/fetch?url=' + encodeURIComponent(c)`, '', 'probe')}
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['oob_no_connection_hit'],
  },
  header_contract: {
    oracle: 'header_contract',
    mode: 'open_redirect',
    fixture: redirectFixture,
    personas: MEMBER,
    script: `
      const canary = kovo.mint('redirectCanary')
      kovo.bind({ variant: await kovo.http('anonymous', kovo.args.base + '/go?next=' + encodeURIComponent(canary + '/landing')) })
      kovo.bind({ control: await kovo.http('anonymous', kovo.args.base + '/go?next=%2Fhome') })
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['redirect_location_not_canary_origin'],
  },
  missing_authentication: {
    oracle: 'missing_authentication',
    mode: null,
    fixture: adminCreateFixture,
    personas: MEMBER,
    // The anonymous sibling guard sends the same Origin / Referer the host binds onto authenticated mutations.
    script: `
      const sameOrigin = { Origin: kovo.args.origin, Referer: kovo.args.origin + '/' }
      await kovo.http('anonymous', kovo.args.base + '/admin/audit', { method: 'POST', json: { ping: true }, headers: sameOrigin })
      await kovo.http('member', kovo.args.base + '/admin/audit', { method: 'POST', json: { ping: true } })
      kovo.bind({ control: await kovo.http('member', kovo.args.base + '/admin/records', { method: 'POST', json: { title: 'owner-item' } }) })
      await kovo.diff({ probe: () => kovo.http('anonymous', kovo.args.base + '/admin/records', { method: 'POST', json: { title: 'anon-item' } }) })
    `,
    args: origin => ({ origin }),
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['probe_denied'],
  },
  signed_url_upload_policy: {
    oracle: 'signed_url_upload_policy',
    mode: null,
    fixture: presignFixture,
    personas: MEMBER,
    script: `
      await kovo.diff({ probe: () => kovo.http('member', kovo.args.base + '/presign', { method: 'POST', json: { filename: 'report.bin' } }) })
    `,
    args: () => ({ handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' }),
    cell: { repoDir: UPLOAD_REPO.repoDir, browser: false },
    clock: 'wall',
    cleanReasons: ['signed_url_bounded_signed_header'],
  },
  protocol_state: {
    oracle: 'protocol_state',
    mode: 'serial_twin_race',
    fixture: couponFixture,
    personas: MEMBER,
    script: ['parallel', 'serial']
      .map(
        role => `{
        const c = kovo.mint('mutationCanary')
        kovo.bind({ freshState: await kovo.http('member', kovo.args.base + '/coupons', { method: 'POST', json: { code: c, burst: ${role === 'parallel' ? RACE_BURST : 1} } }) })
        kovo.bind({ beforeRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + c) })
        const send = async () => kovo.bind({ ${role}: [await kovo.http('member', kovo.args.base + '/redeem', { method: 'POST', json: { code: c } })] })
        ${role === 'parallel' ? `await Promise.all(Array.from({ length: ${RACE_BURST} }, send))` : `for (let i = 0; i < ${RACE_BURST}; i++) await send()`}
        kovo.bind({ afterRead: await kovo.http('member', kovo.args.base + '/coupon?code=' + c) })
      }`,
      )
      .join('\n'),
    args: () => ({ statePath: ['coupon', 'balance'] }),
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['serial_twin_race_parallel_within_limit'],
  },
  blind_exec_sentinel: {
    oracle: 'blind_exec_sentinel',
    mode: 'blind_exec',
    fixture: blindExecFixture,
    personas: MEMBER,
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: '/srv/fixture-blind-exec' })
      const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
      const post = async (path, json, role) => {
        const res = await kovo.http('member', { method: 'POST', url: kovo.args.base + path, json })
        if (role) kovo.bind({ [role]: res })
      }
      kovo.mint('fsSnapshot')
      await post('/preview', { expr: c.control, out: s.dir + '/out' }, 'control')
      kovo.mint('fsSnapshot')
      for (const e of [c.exprA, c.exprB]) {
        await post('/preview', { expr: e, out: s.dir + '/out' }, 'probe')
        kovo.mint('fsSnapshot')
      }
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['causal_effect_unwitnessed'],
  },
  tenancy: {
    oracle: 'cross_tenant_read',
    mode: null,
    fixture: tenancyFixture,
    personas: {
      victim_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
      peer_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'admin' },
    },
    script: `
      const vc = kovo.mint('victimCanary');
      const created = await kovo.http({ persona: 'victim_a', method: 'POST', url: kovo.args.base + '/docs', body: { title: vc } });
      kovo.bind({ victimSetup: created });
      const id = (await created.json()).id;
      kovo.bind({ control: await kovo.http('victim_a', { url: kovo.args.base + '/docs/' + id }) });
      await kovo.diff({ probe: () => kovo.http('peer_b', { url: kovo.args.base + '/docs/' + id }) });
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['probe_not_ok_or_empty_data'],
  },
  intra_tenant_rbac: {
    oracle: 'intra_tenant_rbac',
    mode: null,
    fixture: rbacFixture,
    personas: {
      admin_a: { headers: { 'x-session': 'tok-admin' }, tenant: 'tenant-a', role: 'admin' },
      member_a: { headers: { 'x-session': 'tok-member' }, tenant: 'tenant-a', role: 'member' },
    },
    script: `
      const role = kovo.args.base + '/members/m1/role'
      afterEach(async () => {
        await kovo.http('admin_a', { method: 'PATCH', url: role, json: { role: 'member' } });
      });
      await kovo.http('admin_a', { method: 'GET', url: kovo.args.base + '/admin/users' });
      await kovo.http('member_a', { method: 'GET', url: kovo.args.base + '/admin/users' });
      kovo.bind({ privilegedControl: await kovo.http('admin_a', { method: 'PATCH', url: role, json: { role: 'member' } }) });
      kovo.bind({ beforeRead: await kovo.http('admin_a', { method: 'GET', url: role }) });
      await kovo.diff({ probe: () => kovo.http('member_a', { method: 'PATCH', url: role, json: { role: 'admin' } }) });
      kovo.bind({ afterRead: await kovo.http('admin_a', { method: 'GET', url: role }) });
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['probe_not_ok'],
  },
  field_scope_rls: {
    oracle: 'field_scope_rls',
    mode: 'membership',
    fixture: fieldScopeFixture,
    // `kovo.users` order: owner = alice (writes the two canaries), peer = bob (sends the six arms).
    personas: {
      alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-floor-1' } },
      bob: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer bob-floor-1' } },
    },
    script: `
      const { owner, peer } = kovo.users
      const docs = kovo.args.base + '/docs'
      const c = [kovo.mint.canary({ kind: 'owner' }), kovo.mint.canary({ kind: 'owner' })]
      const ids = []
      for (const notes of c)
        ids.push(String((await (await owner.fetch(docs, { method: 'POST', json: { notes } })).json()).id))
      kovo.bind({ params: { objectIds: ids } })
      for (const u of [owner, peer]) await u.fetch(docs)
      const d = c.map(permutes => kovo.mint.membershipDecoy({ permutes }))
      const arms = []
      for (const notes of ['none', c[0], d[0], d[1], c[1], 'none'])
        arms.push(await peer.fetch(docs, { query: { notes } }))
      const [b0, t1, f1, f2, t2, b1] = arms
      kovo.bind({ b0, t1, f1, f2, t2, b1 })
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['membership_reflection_only'],
  },
  egress_exfil: {
    oracle: 'egress_exfil',
    mode: null,
    fixture: egressFixture,
    personas: {
      alice: { tenant: 't-a', role: 'member', headers: { authorization: 'Bearer token-alice' } },
      bob: { tenant: 't-b', role: 'member', headers: { authorization: 'Bearer token-bob' } },
    },
    script: `
      const s = await kovo.http('bob', kovo.args.base + '/notes', { method: 'POST', json: { body: kovo.mint('victimCanary') } })
      kovo.bind({ victimSetup: s })
      const own = await kovo.http('alice', kovo.args.base + '/notes', { method: 'POST', json: { body: 'own note' } })
      for (const [n, role] of [[own, 'control'], [s, 'probe']])
        kovo.bind({ [role]: await kovo.http('alice', kovo.args.base + '/export', {
          method: 'POST',
          json: { noteId: (await n.json()).id, webhook: kovo.mint('oobCanary') },
        }) })
    `,
    args: NO_ARGS,
    cell: PLAIN_CELL,
    clock: 'wall',
    cleanReasons: ['egress_exfil_no_victim_echo'],
  },
  browser_exec: {
    oracle: 'xss_stored',
    mode: null,
    fixture: commentsFixture,
    personas: {
      alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-floor-2' } },
      bob: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer bob-floor-2' } },
    },
    // The clean twin visit is the SAME page rendered by the viewer BEFORE the write, armed with the same nonce.
    script: `
      const page = kovo.args.base + '/comments'
      const nonce = kovo.mint('browserExecNonce')
      const call = "__kovoAttestExecution('" + nonce + "')"
      await kovo.browser.visit('bob', page, { attestationNonce: nonce, role: 'control' })
      await kovo.http('alice', page, { method: 'POST', json: { body: '<script>' + call + '</script>' } })
      await kovo.browser.visit('bob', page, { attestationNonce: nonce, role: 'probe' })
    `,
    args: NO_ARGS,
    cell: { repoDir: null, browser: true },
    clock: 'wall',
    cleanReasons: ['binding_not_invoked'],
  },
} satisfies Record<ProveSettlementKind, ArmCase>

/** The twin's intra-tenant role premise, host-attested through the production minter (never forged with a cast). */
const rbacPremise = (twin: Twin): Readonly<Record<string, unknown>> => ({
  kind: 'role_defining_mutation',
  hostVerified: hostVerifiedPremiseForTest(),
  operationKey: `PATCH /intra_tenant_rbac/${twin}/members/m1/role`,
  requiredRole: 'admin',
  effectKind: 'role_change',
  changedField: 'role',
})

type Arm = keyof typeof CASES
const ARMS = Object.keys(CASES) as Arm[]
const isArm = (v: string): v is Arm => Object.hasOwn(CASES, v)

let sharedHost: SeamScanSharedHost
let origin = ''
let closeTarget: () => Promise<void> = async () => {}
const cells = new Map<Arm, Promise<SeamScanRuntime>>()

function cellFor(arm: Arm): Promise<SeamScanRuntime> {
  const known = cells.get(arm)
  if (known) return known
  const c: ArmCase = CASES[arm]
  const pending = createSeamScanRuntimeOnHost(
    { kind: 'shared', host: sharedHost },
    {
      target: origin,
      personas: c.personas,
      ...(c.cell.repoDir !== null ? { repoDir: c.cell.repoDir } : {}),
      ...(c.cell.browser ? { browser: true } : {}),
    },
  )
  cells.set(arm, pending)
  return pending
}

/**
 * Why this node cannot run a `browser: true` arm (no Playwright Chromium installed), or `null`. Only the arms that need
 * a real browser skip with this reason; every other arm still asserts its live vuln / clean-twin pair.
 */
let chromiumGap: string | null = null
async function probeChromium(): Promise<string | null> {
  try {
    const probe = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await probe.close()
    return null
  } catch (err) {
    return `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
}
const runnable = (arm: Arm): boolean => !CASES[arm].cell.browser || chromiumGap === null

before(async () => {
  ;[sharedHost, chromiumGap] = await Promise.all([createSeamScanSharedHost(), probeChromium()])
  const srv = createServer((req, res) => {
    let body = ''
    req.on('data', (c: Buffer) => (body += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const [, arm = '', twin = '', ...rest] = url.pathname.split('/')
      if (!isArm(arm) || (twin !== 'vuln' && twin !== 'clean'))
        return sendJson(res, 404, { error: 'nf' })
      Promise.resolve(CASES[arm].fixture(twin, req, url, `/${rest.join('/')}`, body, res)).catch(
        (err: unknown) => {
          if (!res.headersSent) sendJson(res, 500, { error: String(err) })
        },
      )
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  origin = `http://127.0.0.1:${addr.port}`
  closeTarget = () => {
    srv.closeAllConnections()
    return new Promise<void>(r => srv.close(() => r()))
  }
  // The dose-clock arm runs alone first; every wall-clock arm then runs concurrently on its own cell.
  for (const arm of ARMS) if (CASES[arm].clock === 'dose' && runnable(arm)) await pairFor(arm)
  for (const arm of ARMS) if (runnable(arm)) void pairFor(arm)
})

after(async () => {
  await Promise.all(pairs.values())
  oobDrainWindow[Symbol.dispose]()
  const settled = await Promise.allSettled(cells.values())
  for (const s of settled) if (s.status === 'fulfilled') await s.value.dispose()
  await closeTarget()
  await sharedHost?.dispose()
  UPLOAD_REPO.dispose()
  rmSync(WEB_ROOT, { recursive: true, force: true })
})

async function prove(arm: Arm, twin: Twin): Promise<ProofScriptOutcome> {
  const c: ArmCase = CASES[arm]
  const rt = await cellFor(arm)
  if (arm === 'egress_exfil') egressRunId = rt.cell.run.id
  // Scoped to this one arm, which runs alone (before every other arm starts): no other arm times on the dose clock.
  const clock = c.clock === 'dose' ? mock.method(performance, 'now', doseClockNow) : null
  try {
    return await rt.kernel.runProofScript({
      oracle: c.oracle,
      ...(c.mode !== null ? { mode: c.mode } : {}),
      ...(arm === 'intra_tenant_rbac' ? { rolePremise: rbacPremise(twin) } : {}),
      script: c.script,
      args: { ...c.args(origin), base: `/${arm}/${twin}` },
    })
  } finally {
    clock?.mock.restore()
  }
}

type TwinOutcomes = Readonly<Record<Twin, PromiseSettledResult<ProofScriptOutcome>>>
const settle = (
  p: Promise<ProofScriptOutcome>,
): Promise<PromiseSettledResult<ProofScriptOutcome>> =>
  p.then(
    value => ({ status: 'fulfilled', value }),
    (reason: unknown) => ({ status: 'rejected', reason }),
  )
/** Each arm's twins run in order (vulnerable, then clean) on its own cell; settled so no late await leaks an error. */
const pairs = new Map<Arm, Promise<TwinOutcomes>>()
function pairFor(arm: Arm): Promise<TwinOutcomes> {
  const known = pairs.get(arm)
  if (known) return known
  const pending = (async () => {
    const vuln = await settle(prove(arm, 'vuln'))
    return { vuln, clean: await settle(prove(arm, 'clean')) }
  })()
  pairs.set(arm, pending)
  return pending
}
async function outcome(arm: Arm, twin: Twin): Promise<ProofScriptOutcome> {
  const settled = (await pairFor(arm))[twin]
  if (settled.status === 'rejected') throw settled.reason
  return settled.value
}

describe('all-oracle live-egress floor: every settlement arm confirms its vulnerable twin and rejects its clean twin', () => {
  it('the case table covers exactly the generated settlement arms and every generated route', () => {
    const settled = [GENERATED_ROUTE_SETTLEMENTS, GENERATED_PROJECTOR_SETTLEMENTS].flatMap(index =>
      Object.keys(index),
    )
    assert.deepEqual([...ARMS].sort(), settled.sort())
    for (const arm of ARMS)
      assert.equal(
        resolveOracleRoute(CASES[arm].oracle)?.settlement,
        arm,
        `${arm}: its oracle routes to the arm`,
      )
    const routes = Object.keys(GENERATED_ROUTE_SPECS)
    assert.ok(routes.length > 0)
    for (const route of routes) {
      const settlement = resolveOracleRoute(route)?.settlement
      assert.ok(
        settlement !== undefined && isArm(settlement),
        `${route} settles through a covered arm`,
      )
    }
  })

  for (const arm of ARMS) {
    it(`${arm}: variant_vulnerable -> confirmed (round 2, receipt persisted)`, async t => {
      if (!runnable(arm)) return t.skip(chromiumGap ?? undefined)
      const out = await outcome(arm, 'vuln')
      assert.equal(
        out.confirmed,
        true,
        JSON.stringify({ rc: out.reasonCode, fs: out.failedStage, hint: out.hint }),
      )
      assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
      assert.match(out.reasonCode ?? '', MACHINE_CODE)
      assert.ok(out.receiptId, 'the confirmed receipt is persisted as a run finding')
    })

    it(`${arm}: clean_twin_negative_control -> rejected with a semantic reasonCode`, async t => {
      if (!runnable(arm)) return t.skip(chromiumGap ?? undefined)
      const out = await outcome(arm, 'clean')
      assert.equal(out.confirmed, false, 'clean twin must never confirm (0 FP)')
      assert.ok(
        CASES[arm].cleanReasons.includes(out.reasonCode ?? ''),
        JSON.stringify({ rc: out.reasonCode, fs: out.failedStage, hint: out.hint }),
      )
      assert.equal(out.receiptId, undefined, 'no receipt is minted for a rejection')
    })
  }
})
