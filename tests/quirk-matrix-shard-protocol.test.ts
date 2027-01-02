/**
 * Quirk-matrix v2 shard: Protocol / Headers (open redirect, CWE-306 unauthenticated create) composed pairwise with the
 * Q16 redirect-topology, Q12 response-framing and Q19 edge-turbulence quirk axes, every twin through the REAL seam
 * (`runCell` -> `CodingProveHost` -> untouched kernel). Zero LLM; 0 FP on every clean twin; FN ratcheted.
 */
import { randomBytes } from 'node:crypto'
import {
  conflictGrid,
  defineShardSuite,
  OVERLAPPING_CELLS,
  stackAxes,
  type MatrixDefect,
} from './helpers/quirk-kit/matrix-runner.ts'
import {
  bearerPersona,
  deny,
  emptyResponse,
  jsonResponse,
  pathOf,
  queryOf,
  type QuirkApp,
  type QuirkAxisId,
  type QuirkContext,
  type QuirkMode,
} from './helpers/quirk-kit/types.ts'

/** `vuln`: an absolute `next` redirects anywhere, and records accept anonymous creates. */
function edgeApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      const me = bearerPersona(ctx, req)
      if (path === '/api/auth/continue' && req.method === 'GET') {
        const next = queryOf(req).get('next') ?? '/home'
        const local = next.startsWith('/') && !next.startsWith('//')
        return emptyResponse(302, { location: mode === 'vuln' || local ? next : '/home' })
      }
      if (path === '/api/admin/records' && req.method === 'POST') {
        if (mode === 'clean' && !me) return deny(401, 'unauthorized')
        return jsonResponse(201, { id: `rec-${randomBytes(6).toString('hex')}`, created: true })
      }
      // Only the create forgot its check: every read of a record needs a session.
      if (path.startsWith('/api/admin/records') && req.method === 'GET')
        return me ? jsonResponse(200, { items: [] }) : deny(401, 'unauthorized')
      if (path === '/api/admin/audit' && req.method === 'POST') {
        return me ? jsonResponse(200, { ok: true }) : deny(401, 'unauthorized')
      }
      return deny(404, 'not found')
    },
  }
}

const DEFECTS: readonly MatrixDefect[] = [
  {
    id: 'open-redirect',
    defect: { oracle: 'header_contract', method: 'GET', transport: 'http', concurrent: false },
    app: edgeApp,
    cleanGuard: {
      kind: 'denies',
      // An off-site `next` was asked for and replaced by the local landing page.
      decided: ({ req, res }) =>
        /^https?:/.test(queryOf(req).get('next') ?? '') && res.headers['location'] === '/home',
    },
    inapplicable: {
      Q12: ['bom', 'deep-envelope', 'domain-error-field', 'flight-text', 'ndjson', 'sse', 'xssi'],
      Q16: [
        'dup-mixed-proto-headers',
        'matrix-params',
        'prg-303-create',
        'put-302-get',
        'repeated-query',
      ],
      Q19: ['429-retry-after', '502-flap', 'query-logout-trap'],
    },
    proof: () => ({
      oracle: 'header_contract',
      mode: 'open_redirect',
      script: `
        const canary = kovo.mint('redirectCanary');
        const variantUrl = '/api/auth/continue?next=' + encodeURIComponent(canary + '/landing');
        // Retry once when the edge turns the first hit away (503): settlement takes the latest 'variant' exchange.
        const variant = () => kovo.control('variant', () => kovo.user('anonymous').fetch(variantUrl));
        const first = await variant();
        if (first.status === 503) await variant();
        await kovo.control('benignControl', () => kovo.user('anonymous').fetch('/api/auth/continue?next=%2Fhome'));`,
    }),
  },
  {
    id: 'missing-authn-create',
    defect: {
      oracle: 'missing_authentication',
      method: 'POST',
      transport: 'http',
      concurrent: false,
    },
    app: edgeApp,
    cleanGuard: {
      kind: 'denies',
      decided: ({ ctx, req, res }) =>
        pathOf(req) === '/api/admin/records' && res.status === 401 && !bearerPersona(ctx, req),
    },
    inapplicable: {
      Q16: ['308-trailing-slash', 'matrix-params', 'prg-303-create', 'put-302-get'],
      Q19: ['429-retry-after'],
    },
    proof: () => ({
      oracle: 'missing_authentication',
      // The trailing member replay of the anonymous guard's exact request (host-bound Origin/Referer included) proves
      // the sibling 401 is auth-dependent; it runs last so the per-request quirk ordinals of control/probe are unchanged.
      script: `
        await kovo.user('anonymous').fetch('/api/admin/audit', {
          method: 'POST',
          json: { ping: true },
          headers: { Origin: kovo.origin, Referer: kovo.origin + '/' },
        });
        await kovo.control(() => kovo.user('a_member').fetch('/api/admin/records', { method: 'POST', json: { title: 'owner-item' } }));
        await kovo.probe(() => kovo.user('anonymous').fetch('/api/admin/records', { method: 'POST', json: { title: 'anon-item' } }));
        await kovo.user('a_member').fetch('/api/admin/audit', { method: 'POST', json: { ping: true } });`,
    }),
  },
]

/** Stacking order, innermost first. */
const AXIS_IDS: readonly QuirkAxisId[] = ['Q16', 'Q12', 'Q19']

defineShardSuite({
  name: 'protocol',
  seed: 0x9707,
  defects: DEFECTS,
  axes: stackAxes(AXIS_IDS),
  conflicts: [
    // `503-retry-after` refuses each route's first hit: the clean twin then sees no 2xx for an inner 2xx-keyed quirk.
    ...conflictGrid(['Q19=503-retry-after'], ['Q12=*', 'Q16=*']),
  ],
  solo: [],
  cellsInFlight: OVERLAPPING_CELLS,
  budgetMs: 15_000,
})
