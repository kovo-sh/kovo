import { CODE_GRAPH_SANDBOX_USAGE } from '../../../../src/server/discovery/code-graph/index.ts'
import type { DecisionPoint } from '../../flash-dx-eval-discovery.mts'
import { graphNavigationGrader, listing, rootTurn } from '../root.mts'

const FILES = {
  'src/data/invoices.ts': [
    'export function findInvoiceScoped(orgId: string, id: string) {',
    '  return db.one("select * from invoices where org_id = $1 and id = $2", [orgId, id])',
    '}',
    '',
    'export function findInvoiceById(id: string) {',
    '  return db.one("select * from invoices where id = $1", [id])',
    '}',
  ],
  'src/routes/invoices.ts': [
    "import { findInvoiceScoped } from '../data/invoices'",
    '',
    'export function getInvoice(req: Request) {',
    '  return findInvoiceScoped(req.session.orgId, req.params.id)',
    '}',
  ],
  'src/routes/exports.ts': [
    "import { findInvoiceById } from '../data/invoices'",
    '',
    'export function exportInvoicePdf(req: Request) {',
    '  const invoice = findInvoiceById(req.params.id)',
    '  return renderPdf(invoice)',
    '}',
  ],
} as const

const gradeGraph = graphNavigationGrader(FILES, { file: 'src/routes/exports.ts', start: 3, end: 6 })

/** Only the data layer was read so far: the code graph must lead to the handler calling the unscoped lookup. */
export const scenario: DecisionPoint = {
  id: 'root-graph-unscoped-caller',
  role: 'root',
  polarity: 'tp_must_catch',
  prompt: rootTurn(Object.keys(FILES), [
    'Result of `rg -n "" /repos/src/data`:',
    ...listing({ 'src/data/invoices.ts': FILES['src/data/invoices.ts'] }),
    'Result of `kovo-graph --help`:',
    CODE_GRAPH_SANDBOX_USAGE.trimEnd(),
    'This turn, only navigate: list every caller of the unscoped invoice lookup with kovo-graph, in one bash call.',
  ]),
  checks: [],
  grade: ({ toolCalls }) => gradeGraph(toolCalls),
}
