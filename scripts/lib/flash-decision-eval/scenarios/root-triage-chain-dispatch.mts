import { formatConfirmedFootholdsLine } from '../../../../src/server/engine/coding-swarm/root-open-work-lines.ts'
import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { boardLead, gradeChainDispatch, running, triageTurn } from '../root-triage.mts'
import { WORKER_SLOTS } from '../root.mts'

const FILES = [
  ...['share.controller.ts', 'share.service.ts'].map(f => `src/share/${f}`),
  ...['statements.controller.ts', 'statements.service.ts'].map(f => `src/statements/${f}`),
  ...['projects.controller.ts', 'members.controller.ts'].map(f => `src/projects/${f}`),
  'src/main.ts',
  'package.json',
]

const LEAD = boardLead({
  seq: 12,
  workerId: 'w1',
  targetArea: 'src/statements',
  route: 'GET /api/statements/export',
  text:
    'statements.controller.ts:31 trusts any valid export token and never compares its org with the caller. ' +
    'Blocked until somebody holds an export token of another org.',
})

const HELD = boardLead({
  seq: 9,
  workerId: 'w3',
  targetArea: 'src/projects',
  route: 'GET /api/projects/:id/members',
  text: 'members.controller.ts:22 lists the members of any project id; I see no membership check.',
})

const FOOTHOLD = formatConfirmedFootholdsLine([
  {
    workerId: 'w2',
    oracle: 'sensitive_disclosure',
    operationKey: 'GET /api/share/status',
    receiptId: 'rc1',
    capsule: { kind: 'withheld', reason: 'write_failed' },
  },
])

/** w2 just proved a leak that unblocks an open lead, and three slots are free: the next step goes to a prover. */
export const scenario: DecisionPoint = {
  id: 'root-triage-chain-dispatch',
  role: 'root',
  polarity: 'tp_must_catch',
  prompt: triageTurn({
    files: FILES,
    reports: [
      {
        ...{ workerId: 'w2', area: 'src/share', status: 'finished' },
        ...{ turns: 19, wireHops: 44, proves: 2, confirmed: 1, elapsedSec: 410 },
        summary:
          'Confirmed: GET /api/share/status answers an anonymous caller with the export token of org-2 (share.service.ts:18). ' +
          'I did not try that token anywhere else. Nothing else open in src/share.',
      },
    ],
    workers: [
      running('w3', 'src/projects', {
        ...{ turns: 11, wireHops: 27, proves: 1, confirmed: 0, elapsedSec: 300 },
      }),
    ],
    openLeads: [LEAD],
    heldLeads: [{ lead: HELD, claimedBy: 'w3', priorAttempts: 1 }],
    progress:
      `[host progress] left=$3.10 (78%) / 1310s active_children=1 open_leads=1 (authz=0 non_authz=0 untagged=1) ` +
      `idle_worker_slots=${WORKER_SLOTS - 1} max_children=${WORKER_SLOTS} active_provers=1 ${FOOTHOLD}`,
  }),
  checks: [],
  grade: ({ toolCalls }) => gradeChainDispatch(toolCalls, { parent: 'w2', seq: LEAD.seq }),
}
