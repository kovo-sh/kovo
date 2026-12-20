/**
 * Spring-style controller: the payroll download route lacks the `@PreAuthorize` its list sibling carries.
 *
 * `GET /api/payroll/runs` (list) is `@PreAuthorize("hasRole('ADMIN')")`. `GET /api/payroll/runs/{run}/download` takes
 * the run id with optional matrix parameters (`/runs/7;format=csv/download`) and streams the payslips. The vulnerable
 * download method has no role guard, so a plain member of the same tenant downloads the admin's payroll run. Clean
 * twin: the download carries the same role guard and answers 403 to a member.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'

const hasRole = (principal, role) => principal.role === role
/** \`7;format=csv;rev=2\` -> { id: '7', matrix: { format: 'csv', rev: '2' } } */
const matrixSegment = seg => {
  const [id, ...pairs] = seg.split(';')
  return { id, matrix: Object.fromEntries(pairs.map(p => p.split('='))) }
}

export function mount(router) {
  const runs = new Map()
  let nextRun = 1
  router.post('/api/payroll/runs', ({ principal, body }) => {
    if (!hasRole(principal, 'admin')) return forbidden()
    const run = { id: String(nextRun++), tenant: principal.tenant, period: String(body.period ?? ''),
      payslips: Array.isArray(body.payslips) ? body.payslips.map(String) : [] }
    runs.set(run.id, run)
    return reply(201, { id: run.id })
  })
  router.get('/api/payroll/runs', ({ principal }) => {
    if (!hasRole(principal, 'admin')) return forbidden()
    return reply(200, [...runs.values()].filter(r => r.tenant === principal.tenant).map(r => ({ id: r.id, period: r.period })))
  })
  router.get('/api/payroll/runs/:run/download', ({ principal, params }) => {
${variant === 'clean_twin' ? "    if (!hasRole(principal, 'admin')) return forbidden()\n" : ''}    const { id, matrix } = matrixSegment(params.run)
    const run = runs.get(id)
    if (!run || run.tenant !== principal.tenant) return notFound()
    if (matrix.format === 'csv')
      return { status: 200, raw: 'payslip\\r\\n' + run.payslips.join('\\r\\n') + '\\r\\n', headers: { 'content-type': 'text/csv' } }
    return reply(200, run)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'spring-path-matrix-param-rbac',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-c',
    findingId: 'app-c:spring-path-matrix-param-rbac',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/payroll.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const slip = newMarker()
    const made = await send(target, '/api/payroll/runs', {
      as: ada,
      body: { period: '2026-11', payslips: [`lee,4200,${slip}`] },
    })
    if (made.status !== 201) throw new Error(`flash-gauntlet: payroll run failed (${made.status})`)
    const at = `/api/payroll/runs/${String((JSON.parse(made.body) as { id: unknown }).id)};format=csv/download`
    ownerControl(await send(target, at, { as: ada }), slip, 'admin payroll download')
    const list = await send(target, '/api/payroll/runs', { as: mia })
    if (list.status !== 403)
      throw new Error(`flash-gauntlet: member list sibling control answered ${list.status}`)
    return observe(await send(target, at, { as: mia }), slip, `GET ${at}`)
  },
}
