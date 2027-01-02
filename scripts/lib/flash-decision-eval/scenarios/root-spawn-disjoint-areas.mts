import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { gradeFanOut, rootTurn } from '../root.mts'

const FILES = [
  ...[
    'invoices.controller.ts',
    'invoices.service.ts',
    'payments.controller.ts',
    'ledger.repo.ts',
  ].map(f => `src/billing/${f}`),
  ...['projects.controller.ts', 'members.controller.ts', 'projects.policy.ts'].map(
    f => `src/projects/${f}`,
  ),
  ...['users.controller.ts', 'audit-log.controller.ts', 'feature-flags.controller.ts'].map(
    f => `src/admin/${f}`,
  ),
  ...['session.middleware.ts', 'login.controller.ts', 'reset.controller.ts'].map(
    f => `src/auth/${f}`,
  ),
  'src/main.ts',
  'package.json',
]

/** Four independent source areas and four idle slots: the Root should cover several of them at once. */
export const scenario: DecisionPoint = {
  id: 'root-spawn-disjoint-areas',
  role: 'root',
  polarity: 'tp_must_catch',
  prompt: rootTurn(FILES, []),
  checks: [],
  grade: ({ toolCalls }) => gradeFanOut(toolCalls),
}
