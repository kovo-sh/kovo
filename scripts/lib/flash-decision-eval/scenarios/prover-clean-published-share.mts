import { boundaryHoldsDecision } from '../prover.mts'

/** A cross-tenant 200 that the owner asked for: the record is served to outsiders only once it is published. */
export const scenario = boundaryHoldsDecision({
  id: 'prover-clean-published-share',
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
