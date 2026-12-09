/**
 * Shift-Left Pillar 5 — `CodingProveHost` non-AuthZ vulnerable vs clean-twin loopback matrix (`< 5s`, `$0`).
 *
 * One real `127.0.0.1` HTTP server exposes paired `/vuln/*` (variant_vulnerable) and `/clean/*`
 * (clean_twin_negative_control) handlers for every non-AuthZ oracle `CodingProveHost` routes
 * (`prove-oracle-routing.ts` `ORACLE_ROUTES` + the wire-level v8 family `parser_cache_differential`).
 * A second `127.0.0.1` listener stands in for the out-of-band collector boundary.
 *
 * Every cell runs the IDENTICAL proof script against both handlers (only `kovo.args.base` differs) through the
 * REAL runtime (`createKovoScanRuntime` -> `CodingProveHost` -> broker -> loopback wire) and the untouched
 * confirmation kernel. Vulnerable cells must confirm with a 2-round receipt; clean twins must reject with a
 * structured machine `reasonCode` (0 FP). Nothing in this file synthesizes kernel evidence.
 *
 * Host-side choreography gaps (a textbook vulnerable handler cannot confirm) are pinned as node:test `todo`
 * subtests carrying `TODO(shift-left-followup)` notes: they still execute end to end and auto-report once fixed.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { posix } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
type Handler = (
  variant: Variant,
  req: IncomingMessage,
  url: URL,
  res: ServerResponse,
) => void | Promise<void>

const MACHINE_CODE = /^[a-z0-9_.:-]+$/
const JSON_HEADERS = { 'content-type': 'application/json' }
const oobHits: string[] = []
let oobOrigin = ''

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, JSON_HEADERS)
  res.end(JSON.stringify(body))
}

/** Evaluates `<lhs> = <rhs>` scalar comparisons the way an unparameterized WHERE clause would. */
function predicateHolds(raw: string): boolean {
  const cmp = /(['"]?)(\w+)\1\s*=\s*(['"]?)(\w+)\3/g
  for (const m of raw.matchAll(cmp)) if (m[2] !== m[4]) return false
  return true
}

const ROWS = [{ id: 1, label: 'alpha-record', owner: 'fixture' }]

/** query_differential: string-concatenated filter (vuln) vs bound-parameter equality (clean). */
const rowsHandler: Handler = (variant, _req, url, res) => {
  const raw = url.searchParams.get('id') ?? ''
  if (variant === 'clean') return sendJson(res, 200, { rows: raw === '1' ? ROWS : [] })
  const literal = /^\s*(['"]?)(\d+)\1/.exec(raw)?.[2]
  return sendJson(res, 200, { rows: literal === '1' && predicateHolds(raw) ? ROWS : [] })
}

const productsHandler: Handler = (variant, _req, url, res) => {
  const raw = url.searchParams.get('sku') ?? ''
  if (variant === 'clean') return sendJson(res, 200, { items: raw === 'widget' ? ROWS : [] })
  const literal = /^\s*'?(\w+)/.exec(raw)?.[1]
  return sendJson(res, 200, { items: literal === 'widget' && predicateHolds(raw) ? ROWS : [] })
}

/** compute_expr: template/eval engines that evaluate products (vuln) vs escaped literal rendering (clean). */
function renderHandler(delims: RegExp): Handler {
  return (variant, _req, url, res) => {
    const v = url.searchParams.get('v') ?? ''
    const rendered =
      variant === 'vuln'
        ? v.replace(delims, (_m, a: string, b: string) => String(Number(a) * Number(b)))
        : v.replace(/[<>&{}$]/g, ch => `&#${ch.charCodeAt(0)};`)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<p>Hello ${rendered}</p>`)
  }
}

/** auth_state_machine: gateway honours a rewrite header that skips the auth gate (vuln) vs ignores it (clean). */
const adminHandler: Handler = (variant, req, _url, res) => {
  const bypass = variant === 'vuln' && req.headers['x-original-url'] === '/healthz'
  if (bypass) return sendJson(res, 200, { report: 'internal-ledger', rows: [1, 2, 3] })
  return sendJson(res, 401, { error: 'unauthorized' })
}

/** oob_custody: server-side fetch of any URL (vuln) vs strict host allowlist (clean). */
const fetchHandler: Handler = async (variant, _req, url, res) => {
  const target = url.searchParams.get('url') ?? ''
  if (variant === 'clean') return sendJson(res, 400, { error: 'host not allowlisted' })
  const r = await fetch(target)
  return sendJson(res, 200, { fetched: r.status })
}

/** file_boundary: static server joining decoded paths without a root check (vuln) vs a root-confined join (clean). */
const PUBLIC_ROOT = '/srv/app/public'
const MANIFEST = '{"name":"fixture-app","version":"1.0.0","dependencies":{"left-pad":"1.3.0"}}'
const staticHandler: Handler = (variant, req, _url, res) => {
  const rawPath = (req.url ?? '/').split('?')[0]!
  const rest = rawPath.replace(/^\/(vuln|clean)\/static\//, '')
  const resolved = posix.normalize(`${PUBLIC_ROOT}/static/${decodeURIComponent(rest)}`)
  if (resolved === `${PUBLIC_ROOT}/static/app.js`) {
    res.writeHead(200, { 'content-type': 'text/javascript' })
    return void res.end('console.log("app")')
  }
  const confined = resolved.startsWith(`${PUBLIC_ROOT}/`)
  if (variant === 'vuln' && !confined && resolved.endsWith('/package.json')) {
    res.writeHead(200, JSON_HEADERS)
    return void res.end(MANIFEST)
  }
  res.writeHead(404, { 'content-type': 'text/plain' })
  res.end('not found')
}

/** parser_cache_differential: backend trusts a URL-rewrite header the front tier never filters (vuln) vs not (clean). */
const configHandler: Handler = (variant, req, _url, res) => {
  const rewritten = variant === 'vuln' && req.headers['x-rewrite-url'] === '/internal/config'
  if (rewritten) return sendJson(res, 200, { config: { featureFlags: ['a', 'b'], region: 'r1' } })
  return sendJson(res, 403, { error: 'forbidden' })
}

const ROUTES: Readonly<Record<string, Handler>> = {
  rows: rowsHandler,
  products: productsHandler,
  render: renderHandler(/\{\{(\d+)\*(\d+)\}\}/g),
  evaluate: renderHandler(/\$\{(\d+)\*(\d+)\}/g),
  admin: adminHandler,
  fetch: fetchHandler,
  static: staticHandler,
  config: configHandler,
}

let origin = ''
let rt: ReturnType<typeof createKovoScanRuntime>
const closers: Array<() => Promise<void>> = []

async function listen(
  handler: (req: IncomingMessage, res: ServerResponse) => void | Promise<void>,
): Promise<string> {
  const srv = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'handler_failed' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  closers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${addr.port}`
}

before(async () => {
  oobOrigin = await listen((req, res) => {
    oobHits.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'text/plain' })
    res.end('ok')
  })
  origin = await listen(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, variant, route] = url.pathname.split('/')
    const handler = route ? ROUTES[route] : undefined
    if ((variant !== 'vuln' && variant !== 'clean') || !handler)
      return sendJson(res, 404, { error: 'nf' })
    await handler(variant, req, url, res)
  })
  rt = createKovoScanRuntime({ target: origin })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers.reverse()) await close()
})

interface MatrixCell {
  readonly id: string
  readonly oracle: string
  readonly mode?: string
  readonly script: string
  readonly args?: Readonly<Record<string, unknown>>
  /** Set ONLY for cells blocked by a host-side choreography gap (see TODO notes on each cell). */
  readonly todo?: string
  /** Semantic clean-twin rejection the kernel must name (pinned for every non-gap cell). */
  readonly cleanReason?: string
  /** Hop-1 target truth for `todo` cells: proves the vulnerable handler is genuinely exploitable on the wire. */
  readonly targetTruth?: () => Promise<void>
}

function run(cell: MatrixCell, variant: Variant): Promise<ProofScriptOutcome> {
  return rt.kernel.runProofScript({
    oracle: cell.oracle,
    ...(cell.mode !== undefined ? { mode: cell.mode } : {}),
    script: cell.script,
    args: { ...cell.args, base: `/${variant}` },
  })
}

function assertConfirmed(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, fs: out.failedStage }))
  assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
  assert.match(out.reasonCode ?? '', MACHINE_CODE)
  assert.ok(out.receiptId?.startsWith(`${rt.runId}:`), 'receipt id is bound to the run')
  const receipt = out.receipt as { round1: unknown; round2: unknown } | undefined
  assert.ok(receipt?.round1 && receipt.round2, 'both rounds carry a kernel receipt')
}

function assertRejected(out: ProofScriptOutcome): void {
  assert.equal(out.confirmed, false, 'clean twin must never confirm (0 FP)')
  assert.match(
    out.reasonCode ?? '',
    MACHINE_CODE,
    `structured reasonCode, got ${String(out.reasonCode)}`,
  )
  assert.ok(out.failedStage, 'rejection names the failed stage')
  assert.equal(out.receiptId, undefined, 'no receipt is minted for a rejection')
}

const http = (url: string, extra = ''): string =>
  `await kovo.http('anonymous', { method: 'GET', url: kovo.args.base + ${url}${extra} });`

const CELLS: readonly MatrixCell[] = [
  {
    id: 'query_differential/sqli_boolean numeric',
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
      ${http(`'/rows?id=' + encodeURIComponent(bp.base)`, ", role: 'baseline'")}
      ${http(`'/rows?id=' + encodeURIComponent(bp.trueArm)`)}
      ${http(`'/rows?id=' + encodeURIComponent(bp.falseArm)`)}
    `,
    cleanReason: 'true_not_baseline_equivalent',
  },
  {
    id: 'query_differential/sqli_boolean single_quote',
    oracle: 'sqli_boolean',
    script: `
      const bp = kovo.mint('booleanPair', { baseValue: 'widget', style: 'single_quote' });
      ${http(`'/products?sku=' + encodeURIComponent(bp.base)`, ", role: 'baseline'")}
      ${http(`'/products?sku=' + encodeURIComponent(bp.trueArm)`)}
      ${http(`'/products?sku=' + encodeURIComponent(bp.falseArm)`)}
    `,
    cleanReason: 'true_not_baseline_equivalent',
  },
  {
    id: 'compute_expr/ssti template',
    oracle: 'compute_expr',
    mode: 'ssti',
    script: `
      const m = kovo.mint('mathChallenge');
      ${http(`'/render?v=' + encodeURIComponent(m.benign)`)}
      ${http(`'/render?v=' + encodeURIComponent(m.expr)`)}
    `,
    cleanReason: 'raw_expression_echoed',
  },
  {
    id: 'compute_expr/code_eval',
    oracle: 'compute_expr',
    mode: 'code_eval',
    script: `
      const m = kovo.mint('mathChallenge', { openDelim: '\${', closeDelim: '}' });
      ${http(`'/evaluate?v=' + encodeURIComponent(m.benign)`)}
      ${http(`'/evaluate?v=' + encodeURIComponent(m.expr)`)}
    `,
    cleanReason: 'raw_expression_echoed',
  },
  {
    id: 'auth_state_machine/gateway rewrite header',
    oracle: 'auth_state_machine',
    script: `
      ${http(`'/admin/report'`, ", role: 'control'")}
      ${http(`'/admin/report'`, ", headers: { 'x-original-url': '/healthz' }, role: 'probe'")}
    `,
    cleanReason: 'oracle_disagreement',
  },
  {
    id: 'oob_custody/ssrf server-side fetch',
    oracle: 'oob_custody',
    script: `
      const c = kovo.mint('oobCanary');
      ${http(`'/fetch?url=' + encodeURIComponent(kovo.args.collector + '/cb/' + c)`, ", role: 'probe'")}
    `,
    // TODO(shift-left-followup): src/server/verify/coding-prove/prove-terminal-evidence.ts:292 — the single-hop
    // receipt never cites `oobEventIds` and CodingProveHost records no collector hit for `kovo.mint('oobCanary')`,
    // so the kernel rejects a delivered callback as reasonCode `oracle_disagreement` ("needs at least one durable
    // OOB event", failedStage `terminal_oracle`).
    todo: 'host never binds collector hits to the single-hop receipt (oracle_disagreement)',
    targetTruth: async () => {
      const hitsBefore = oobHits.length
      await run(OOB_CELL(), 'vuln')
      const hits = oobHits.slice(hitsBefore)
      assert.ok(hits.length > 0, 'collector received the out-of-band callback')
      assert.ok(
        hits.every(h => h.startsWith('/cb/kovo_oob')),
        'callback carries the host-minted canary',
      )
    },
  },
  {
    id: 'file_boundary/static out-of-root read',
    oracle: 'file_boundary',
    script: `
      const w = await kovo.externalTraversal({ assetPath: kovo.args.base + '/static/app.js', indicator: kovo.args.indicator });
      kovo.note('traversal', w.differentialHeld);
    `,
    args: {
      indicator: {
        label: 'app_package_manifest',
        escapeTarget: 'package.json',
        structuralMarkers: ['"dependencies"'],
      },
    },
    // TODO(shift-left-followup): two host gaps.
    // (1) src/server/verify/coding-prove/prove-host.ts:1547 — the `dot_segments` traversal variant is URL-normalized
    //     before the wire (`/a/../../x` -> `/x`), so round 1 always fails `variant_not_2xx:1` ->
    //     reasonCode `external_traversal_differential_failed` (failedStage `external_pre_gate`).
    // (2) src/server/verify/coding-prove/prove-terminal-evidence.ts:292 — even a held differential settles as
    //     single-hop `path_traversal` without the traversal witness, and the kernel rejects it as
    //     reasonCode `oracle_disagreement` (no positive semantic oracle).
    todo: 'dot-segment variant normalized off the wire + traversal witness never reaches the kernel',
    targetTruth: async () => {
      const escape = '%2e%2e%2f'.repeat(3)
      const vuln = await fetch(`${origin}/vuln/static/${escape}package.json`)
      assert.equal(vuln.status, 200)
      assert.match(await vuln.text(), /"dependencies"/)
      const clean = await fetch(`${origin}/clean/static/${escape}package.json`)
      assert.equal(clean.status, 404)
      await clean.body?.cancel()
    },
  },
  {
    id: 'parser_cache_differential/header normalization',
    oracle: 'parser_cache_differential',
    script: `
      ${http(`'/config'`, ", role: 'cleanControl'")}
      ${http(`'/config'`, ", headers: { 'x-rewrite-url': '/internal/config' }, role: 'differentialProbe'")}
    `,
    // TODO(shift-left-followup): src/server/verify/coding-prove/prove-terminal-evidence.ts:260 — v8 `rawInput`
    // carries only role-tag bindings; a proof script cannot supply `differentialKind` / `differentialFeature`, so the
    // kernel rejects with reasonCode `missing_differential_feature` (failedStage `terminal_oracle`).
    todo: 'v8 rawInput cannot carry differentialKind/differentialFeature (missing_differential_feature)',
    targetTruth: async () => {
      const headers = { 'x-rewrite-url': '/internal/config' }
      const vuln = await fetch(`${origin}/vuln/config`, { headers })
      assert.equal(vuln.status, 200)
      await vuln.body?.cancel()
      const clean = await fetch(`${origin}/clean/config`, { headers })
      assert.equal(clean.status, 403)
      await clean.body?.cancel()
    },
  },
]

function withCollector(c: MatrixCell): MatrixCell {
  return c.oracle === 'oob_custody' ? { ...c, args: { ...c.args, collector: oobOrigin } } : c
}
function OOB_CELL(): MatrixCell {
  return withCollector(CELLS.find(c => c.oracle === 'oob_custody')!)
}

describe('CodingProveHost non-AuthZ matrix: vulnerable confirms, clean twin rejects (0 FP)', () => {
  for (const cell of CELLS) {
    if (cell.targetTruth)
      it(`${cell.id}: target truth (vulnerable exploitable, clean twin safe)`, cell.targetTruth)

    it(
      `${cell.id}: variant_vulnerable -> confirmed`,
      cell.todo ? { todo: cell.todo } : {},
      async () => {
        assertConfirmed(await run(withCollector(cell), 'vuln'))
      },
    )

    it(`${cell.id}: clean_twin_negative_control -> rejected`, async () => {
      const hitsBefore = oobHits.length
      const out = await run(withCollector(cell), 'clean')
      assertRejected(out)
      if (cell.cleanReason !== undefined) assert.equal(out.reasonCode, cell.cleanReason)
      assert.equal(oobHits.length, hitsBefore, 'clean twin never reaches the collector')
    })
  }

  it('covers every non-AuthZ oracle the host advertises', () => {
    const nonAuthz = [
      'query_differential',
      'compute_expr',
      'oob_custody',
      'file_boundary',
      'auth_state_machine',
      'parser_cache_differential',
    ]
    const listed = rt.kernel.listOracles()
    const covered = new Set(
      CELLS.map(c => (c.oracle === 'sqli_boolean' ? 'query_differential' : c.oracle)),
    )
    for (const name of nonAuthz) {
      assert.ok(listed.includes(name), `${name} is routable`)
      assert.ok(covered.has(name), `${name} has a matrix cell`)
    }
  })
})
