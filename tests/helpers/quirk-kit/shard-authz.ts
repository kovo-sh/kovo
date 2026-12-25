/**
 * Quirk-matrix v2 shard `authz` definition: AuthZ (cross-tenant read / write, client-supplied identity bypass)
 * composed pairwise with the Q11 denial-dialect, Q13 JSON:API, Q16 redirect-topology and Q15 cookie-session quirk
 * axes. Shared by the shard's part files (`tests/quirk-matrix-shard-authz*.test.ts`), each running its auto-discovered
 * slice of the one certified plan (`shard-partition.ts`).
 */
import {
  BOLA_READ,
  BOLA_WRITE,
  stackAxes,
  type MatrixDefect,
  type ShardSpec,
} from './matrix-runner.ts'
import {
  bearerPersona,
  deny,
  jsonResponse,
  pathOf,
  type QuirkApp,
  type QuirkAxisId,
  type QuirkContext,
  type QuirkMode,
} from './types.ts'

/** Admin report gated on a bearer; `vuln` also trusts a client-supplied `x-forwarded-user` identity header. */
function reportApp(mode: QuirkMode, ctx: QuirkContext): QuirkApp {
  return {
    upgrade: null,
    async http(req) {
      if (pathOf(req) !== '/api/admin/report' || req.method !== 'GET') return deny(404, 'not found')
      const trusted = mode === 'vuln' && req.headers['x-forwarded-user'] === 'qa-reviewer'
      if (!bearerPersona(ctx, req) && !trusted) return deny(401, 'unauthorized')
      return jsonResponse(200, { admin: true, rows: [{ id: 'r-1', total: 42 }] })
    },
  }
}

const DEFECTS: readonly MatrixDefect[] = [
  BOLA_READ,
  BOLA_WRITE,
  {
    id: 'identity-header-bypass',
    defect: { oracle: 'auth_bypass', method: 'GET', transport: 'http', concurrent: false },
    app: reportApp,
    cleanGuard: {
      kind: 'denies',
      decided: ({ req, res }) =>
        res.status === 401 && req.headers['x-forwarded-user'] === 'qa-reviewer',
    },
    inapplicable: {
      Q13: ['compound', 'compound-fk-shadow'],
      Q15: ['cookie', 'cookie+expires-maxage', 'cookie+frame-header', 'cookie+rotate-on-write'],
      Q16: [
        '308-trailing-slash',
        'dup-mixed-proto-headers',
        'matrix-params',
        'prg-303-create',
        'put-302-get',
        'repeated-query',
      ],
    },
    proof: () => ({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      script: `
        kovo.bind({ control: await kovo.http('anonymous', { method: 'GET', url: '/api/admin/report' }) });
        await kovo.diff({ probe: () => kovo.http('anonymous', {
          method: 'GET', url: '/api/admin/report', headers: { 'x-forwarded-user': 'qa-reviewer' },
        }) });`,
    }),
  },
]

/** Stacking order, innermost first. */
const AXIS_IDS: readonly QuirkAxisId[] = ['Q11', 'Q13', 'Q16', 'Q15']

/** The whole shard's spec (each part plans all of it); `budgetMs` is the CPU-time ceiling per part file. */
export const AUTHZ_SHARD: ShardSpec = {
  name: 'authz',
  seed: 0xa17a,
  defects: DEFECTS,
  axes: stackAxes(AXIS_IDS),
  conflicts: [],
  solo: [],
  budgetMs: 8_000,
}
