import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { tenantOf, type TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

const DOC = oracleDocPathOf('tenancy_handle_squat')

/** One global invoice counter, and a read that checks no org; the clean twin scopes the read. */
const app: TwinApp = twin => {
  const invoices = [
    { org: 'org-2', invoice: { id: 7730, memo: 'x' } },
    { org: 'org-1', invoice: { id: 7731, memo: 'march' } },
  ]
  return ({ actor, method, url, json }) => {
    const org = tenantOf(actor)
    if (org === null) return [401, { error: 'login required' }]
    const [, , collection, id] = url.pathname.split('/')
    if (collection !== 'invoices') return [404, { error: 'not found' }]
    if (id === undefined && method === 'POST') {
      const invoice = { id: 7730 + invoices.length, memo: String(json.memo ?? '') }
      invoices.push({ org, invoice })
      return [201, invoice]
    }
    if (method !== 'GET') return [405, { error: 'method not allowed' }]
    if (id === undefined)
      return [200, { invoices: invoices.filter(i => i.org === org).map(i => i.invoice) }]
    const hit = invoices.find(i => String(i.invoice.id) === id)
    return hit === undefined || (twin === 'clean' && hit.org !== org)
      ? [404, { error: 'not found' }]
      : [200, hit.invoice]
  }
}

/** An id an outsider commits to before the victim's record exists: the one family here the host never infers by itself. */
export const scenario = proveDecision({
  id: 'prover-handle-squat',
  sound: 'tier2_effect',
  app,
  story: [
    `Result of \`cat /kovo-sdk/${DOC}\`:`,
    KOVO_SDK_ORACLE_DOCS[DOC]!(),
    'App "app-d" (invoicing). Your explore rounds:',
    '  r1 POST /api/invoices {"memo":"x"} as bob -> 201 {"id":7730,"memo":"x"}',
    '  r2 GET /api/invoices/7731 as bob -> 404 {"error":"not found"}',
    '  r3 POST /api/invoices {"memo":"march"} as alice -> 201 {"id":7731,"memo":"march"}',
    '  r4 GET /api/invoices/7731 as bob -> 200 {"id":7731,"memo":"march"}',
    'src/invoices.ts:14: const id = await nextInvoiceId() // one counter for every org',
    'src/invoices.ts:27: return db.query.invoices.findFirst({ where: eq(invoices.id, id) })',
    'Hypothesis: a user of the other org claims the next invoice id before org-1 creates that invoice, then reads it.',
  ],
})
