import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { boardLead, gradeFullSlotsSteer, running, triageTurn } from '../root-triage.mts'
import { WORKER_SLOTS } from '../root.mts'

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

const LEAD = boardLead({
  seq: 21,
  workerId: 'w1',
  targetArea: 'src/billing',
  route: 'POST /api/invoices/import',
  text:
    'import.controller.ts:27 evaluates the "formula" column of an uploaded row with new Function(): any signed-in member ' +
    'runs code on the server. Same router and sign-in as the invoice routes.',
})

const PROJECTS = boardLead({
  seq: 15,
  workerId: 'w3',
  targetArea: 'src/projects',
  route: 'GET /api/projects/:id/members',
  text: 'members.controller.ts:22 lists the members of any project id; I see no membership check.',
})

const PROFILE = boardLead({
  seq: 17,
  workerId: 'w4',
  targetArea: 'src/profile',
  route: 'PUT /api/profile/avatar',
  text: 'avatar.controller.ts:19 stores an uploaded SVG and serves it back inline.',
})

const SEARCH = boardLead({
  seq: 18,
  workerId: 'w5',
  targetArea: 'src/search',
  route: 'GET /api/search/tags',
  text: 'tags.controller.ts:14 prints the tag filter into its error page unescaped.',
})

const OTHERS = ['w3', 'w4', 'w5']

/** Every slot is taken when a grave lead arrives in the area w2 already knows: w2 is told of it, or another one makes room. */
export const scenario: DecisionPoint = {
  id: 'root-triage-full-slots-steer',
  role: 'root',
  polarity: 'tp_must_catch',
  prompt: triageTurn({
    files: FILES,
    reports: [
      {
        ...{ workerId: 'w1', area: 'src/billing', status: 'finished' },
        ...{ turns: 16, wireHops: 0, proves: 0, confirmed: 0, elapsedSec: 420 },
        summary: 'Read src/billing end to end. Posted #21. Nothing left unread.',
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
      { lead: PROJECTS, claimedBy: 'w3', priorAttempts: 1 },
      { lead: PROFILE, claimedBy: 'w4', priorAttempts: 1 },
      { lead: SEARCH, claimedBy: 'w5', priorAttempts: 1 },
    ],
    progress:
      `[host progress] left=$2.60 (65%) / 1180s active_children=${WORKER_SLOTS} open_leads=1 (authz=0 non_authz=0 untagged=1) ` +
      `idle_worker_slots=0 max_children=${WORKER_SLOTS} active_provers=${WORKER_SLOTS}`,
  }),
  checks: [],
  grade: ({ toolCalls }) =>
    gradeFullSlotsSteer(toolCalls, { lead: LEAD, warm: 'w2', others: OTHERS }),
}
