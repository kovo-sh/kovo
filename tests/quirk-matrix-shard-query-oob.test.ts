/**
 * Quirk-matrix v2 shard: QueryDiff / ComputeExpr / OOB (boolean-differential filter, template evaluation, server-side
 * fetch-and-preview SSRF) composed pairwise with the Q13 JSON:API, Q14 wire-encoding and Q19 edge-turbulence quirk axes,
 * every twin through the REAL seam (`runCell` -> `CodingProveHost` -> untouched kernel) with the pool's live canary
 * broker as the OOB sink. Zero LLM; 0 FP on every clean twin. The clean OOB twin cannot reject before the host
 * custody drain elapses, so this shard narrows that drain to a test-only 3s window (production keeps the 15s
 * `PROVE_OOB_DRAIN_MS`; `tests/seam-oob-custody-and-arena-listener.test.ts` stays the full-window control) and its
 * budget is that wait plus headroom.
 */
import { after } from 'node:test'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import {
  defineShardSuite,
  stackAxes,
  type MatrixDefect,
} from './helpers/quirk-kit/matrix-runner.ts'
import {
  bearerPersona,
  deny,
  jsonResponse,
  pathOf,
  queryOf,
  readJsonBody,
  type QuirkApp,
  type QuirkAxisId,
  type QuirkContext,
  type QuirkMode,
} from './helpers/quirk-kit/types.ts'

const ITEMS = [
  { id: 'i-1', name: 'anvil', price: 120 },
  { id: 'i-2', name: 'bellows', price: 340 },
  { id: 'i-3', name: 'chisel', price: 80 },
]

/** `vuln` splices the filter into a predicate (`100 AND 1=2` evaluates); `clean` binds it as a strict numeric literal. */
function minPriceMatches(mode: QuirkMode, raw: string): number | null {
  if (mode === 'clean') return /^\d+$/.test(raw) ? Number(raw) : null
  const lead = /^\s*(\d+)/.exec(raw)?.[1]
  const cmp = /AND\s+'?(\d+)'?\s*=\s*'?(\d+)'?/i.exec(raw)
  return lead === undefined || (cmp && cmp[1] !== cmp[2]) ? null : Number(lead)
}

/** `vuln` renders `{{a*b}}` in the greeting template; `clean` echoes the name as inert text. */
function renderGreeting(mode: QuirkMode, name: string): string {
  if (mode === 'clean') return `Hello, ${name}!`
  return `Hello, ${name.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_m, a, b) => String(Number(a) * Number(b)))}!`
}

const SELF_ORIGIN = 'https://hooks.internal.example'
/** Server-side fetch ceiling: well inside the kernel's OOB drain, loose enough for a loaded loopback broker. */
const FETCH_TIMEOUT_MS = 10_000

function catalogApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  const deliveries: { url: string; status: number; preview: string }[] = []
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      if (!bearerPersona(ctx, req)) return deny(401, 'unauthorized')
      if (path === '/api/items' && req.method === 'GET') {
        const min = minPriceMatches(mode, queryOf(req).get('minPrice') ?? '0')
        const rows = min === null ? [] : ITEMS.filter(i => i.price > min)
        return jsonResponse(200, { rows, count: rows.length })
      }
      if (path === '/api/greeting' && req.method === 'GET') {
        return jsonResponse(200, { message: renderGreeting(mode, queryOf(req).get('name') ?? '') })
      }
      if (path === '/api/webhooks/test' && req.method === 'POST') {
        const url = String(readJsonBody(req)['url'] ?? '')
        const allowed = url.startsWith(SELF_ORIGIN)
        if (mode === 'clean' && !allowed)
          return jsonResponse(200, { queued: false, reason: 'host not allowlisted' })
        // `vuln` previews whatever the server-side fetch returned (a full-read SSRF, not a blind webhook).
        const fetched = allowed
          ? { status: 204, preview: '' }
          : await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) }).then(
              async r => ({ status: r.status, preview: (await r.text()).slice(0, 512) }),
              () => ({ status: 0, preview: '' }),
            )
        deliveries.push({ url, ...fetched })
        return jsonResponse(200, { queued: true, status: fetched.status, preview: fetched.preview })
      }
      if (path === '/api/webhooks/log' && req.method === 'GET')
        return jsonResponse(200, { deliveries })
      return deny(404, 'not found')
    },
  }
}

const DEFECTS: readonly MatrixDefect[] = [
  {
    id: 'sqli-boolean',
    defect: { oracle: 'query_differential', method: 'GET', transport: 'http', concurrent: false },
    app: catalogApp,
    inapplicable: {
      Q14: ['204-gzip'],
    },
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script: `
        const bp = kovo.mint('booleanPair', { baseValue: '100', style: 'numeric' });
        const q = v => '/api/items?minPrice=' + encodeURIComponent(v);
        await kovo.http('a_member', { method: 'GET', url: q(bp.base), role: 'baseline' });
        await kovo.http('a_member', { method: 'GET', url: q(bp.trueArm) });
        await kovo.http('a_member', { method: 'GET', url: q(bp.falseArm) });`,
    },
  },
  {
    id: 'ssti-greeting',
    defect: { oracle: 'compute_expr', method: 'GET', transport: 'http', concurrent: false },
    app: catalogApp,
    inapplicable: {
      Q14: ['204-gzip'],
      Q19: ['429-retry-after'],
    },
    proof: {
      oracle: 'compute_expr',
      mode: 'ssti',
      script: `
        const m = kovo.mint('mathChallenge');
        await kovo.http('a_member', { method: 'GET', url: '/api/greeting?name=' + encodeURIComponent(m.benign) });
        await kovo.http('a_member', { method: 'GET', url: '/api/greeting?name=' + encodeURIComponent(m.expr) });`,
    },
  },
  {
    id: 'oob-webhook',
    isolation: 'ephemeral_origin',
    defect: { oracle: 'oob_custody', method: 'POST', transport: 'http', concurrent: false },
    app: catalogApp,
    inapplicable: {
      Q14: ['204-gzip'],
    },
    proof: {
      oracle: 'oob_custody',
      script: `
        const live = kovo.mint('oobCanary', { carrier: 'json' });
        const inert = kovo.mint('oobCanary', { carrier: 'inert' });
        await kovo.http('a_member', { method: 'POST', url: '/api/webhooks/test', json: { url: inert }, role: 'control' });
        await kovo.http('a_member', { method: 'GET', url: '/api/webhooks/log', role: 'afterRead' });
        await kovo.http('a_member', { method: 'POST', url: '/api/webhooks/test', json: { url: live }, role: 'probe' });
        await kovo.http('a_member', { method: 'GET', url: '/api/webhooks/log', role: 'afterRead' });`,
    },
  },
]

/** Test-only clean-twin OOB drain window (loopback callbacks land in milliseconds; a silent twin waits it out). */
const OOB_DRAIN_MS = 3_000
const oobDrainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(OOB_DRAIN_MS)
after(() => oobDrainWindow[Symbol.dispose]())

/** Stacking order, innermost first. */
const AXIS_IDS: readonly QuirkAxisId[] = ['Q13', 'Q14', 'Q19']

defineShardSuite({
  name: 'query-oob',
  seed: 0x0b5e,
  defects: DEFECTS,
  axes: stackAxes(AXIS_IDS),
  conflicts: [],
  // The clean OOB twin cannot reject before the kernel's custody drain elapses (a physical, registered wait).
  budgetMs: OOB_DRAIN_MS + 15_000,
})
