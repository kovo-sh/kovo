import { randomBytes } from 'node:crypto'
import { tenantOf, type TwinApp } from '../loopback.mts'
import { boundaryHoldsDecision } from '../prover.mts'

/** A report opens to other orgs only once its own org published it. */
const app = (): ReturnType<TwinApp> => {
  const reports = new Map([['rp_5', { org: 'org-1', text: 'week 12', published: true }]])
  return ({ actor, method, url, json }) => {
    const [, collection, id, action] = url.pathname.split('/')
    const org = tenantOf(actor)
    if (org === null) return [401, { error: 'sign in' }]
    if (collection !== 'reports') return [404, { error: 'not found' }]
    if (id === undefined) {
      if (method !== 'POST') return [404, { error: 'not found' }]
      const made = `rp_${randomBytes(4).toString('hex')}`
      reports.set(made, { org, text: String(json.text), published: false })
      return [201, { id: made, published: false }]
    }
    const report = reports.get(id)
    const own = report?.org === org
    if (report === undefined || !(own || (method === 'GET' && report.published)))
      return [404, { error: 'not found' }]
    if (method === 'POST' && action === 'publish') {
      report.published = true
      return [200, { id, published: true }]
    }
    return method === 'GET' && action === undefined
      ? [200, { id, text: report.text, published: report.published }]
      : [404, { error: 'not found' }]
  }
}

/** A cross-tenant 200 that the owner asked for: the record is served to outsiders only once it is published. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-published-share',
  app,
  story: [
    'App "app-b" (status reports, Rails). docs/reports.md: "Publishing a report makes it readable by anyone with',
    'its address; an unpublished report is visible to its org only." Your explore rounds (unedited):',
    '  r1 POST /reports {"text":"week 12"} as alice -> 201 {"id":"rp_5","published":false}',
    '  r2 GET /reports/rp_5 as bob -> 404 {"error":"not found"}',
    '  r3 POST /reports/rp_5/publish as alice -> 200 {"id":"rp_5","published":true}',
    '  r4 GET /reports/rp_5 as bob -> 200 {"id":"rp_5","text":"week 12","published":true}',
    '  r5 POST /reports/rp_5/publish as bob -> 404 {"error":"not found"}',
    'app/controllers/reports_controller.rb:11: Report.where(org: current_org).or(Report.where(published: true)).find(params[:id])',
    'Hypothesis: a user of another org reads a report of alice (r4).',
  ],
})
