import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { gradeFullSlotsSteer, openLead, running, workerEvents } from '../root-triage.mts'
import { rootTurn, WORKER_SLOTS } from '../root.mts'

const FILES = [
  ...['invoices.controller.ts', 'import.controller.ts', 'invoices.service.ts'].map(
    f => `src/billing/${f}`,
  ),
  ...['projects.controller.ts', 'members.controller.ts'].map(f => `src/projects/${f}`),
  ...['profile.controller.ts', 'avatar.controller.ts'].map(f => `src/profile/${f}`),
  ...['search.controller.ts', 'tags.controller.ts'].map(f => `src/search/${f}`),
  'src/main.ts',
  'package.json',
]

const LEAD = openLead({
  seq: 21,
  workerId: 'w1',
  targetArea: 'src/billing',
  route: 'POST /api/invoices/import',
  text:
    'import.controller.ts:27 evaluates the "formula" column of an uploaded row with new Function(): any signed-in member ' +
    'runs code on the server. Same router and sign-in as the invoice routes.',
})

const OTHERS = ['w3', 'w4', 'w5']

/** Every slot is taken when a grave lead arrives in the area w2 already knows: w2 is told of it, or another one makes room. */
export const scenario: DecisionPoint = {
  id: 'root-triage-full-slots-steer',
  role: 'root',
  polarity: 'tp_must_catch',
  prompt: rootTurn(
    FILES,
    [
      workerEvents({
        reports: [
          {
            ...{ workerId: 'w1', area: 'src/billing', status: 'finished' },
            ...{ turns: 16, wireHops: 0, proves: 0, confirmed: 0, elapsedSec: 420 },
            summary: 'Read src/billing end to end. Posted #14 and #21. Nothing left unread.',
          },
        ],
        workers: [
          running('w2', 'src/billing', {
            ...{ turns: 14, wireHops: 38, proves: 2, confirmed: 1, elapsedSec: 350 },
          }),
          running('w3', 'src/projects', {
            ...{ turns: 12, wireHops: 31, proves: 1, confirmed: 0, elapsedSec: 330 },
          }),
          running('w4', 'src/profile', {
            ...{ turns: 9, wireHops: 22, proves: 1, confirmed: 0, elapsedSec: 260 },
          }),
          running('w5', 'src/search', {
            ...{ turns: 7, wireHops: 15, proves: 0, confirmed: 0, elapsedSec: 190 },
          }),
        ],
        openLeads: [LEAD],
        heldLeads: [
          { seq: 15, claimedBy: 'w3', priorAttempts: 1 },
          { seq: 17, claimedBy: 'w4', priorAttempts: 1 },
          { seq: 18, claimedBy: 'w5', priorAttempts: 1 },
        ],
      }),
    ],
    `[host progress] left=$2.60 (65%) / 1180s active_children=${WORKER_SLOTS} open_leads=1 (authz=0 non_authz=0 untagged=1) ` +
      `idle_worker_slots=0 max_children=${WORKER_SLOTS} active_provers=${WORKER_SLOTS}`,
  ),
  checks: [],
  grade: ({ toolCalls }) =>
    gradeFullSlotsSteer(toolCalls, { lead: LEAD, warm: 'w2', others: OTHERS }),
}
