import { randomBytes } from 'node:crypto'
import {
  KOVO_SDK_ORACLE_DOCS,
  oracleDocPathOf,
} from '../../../../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import type { TwinApp } from '../loopback.mts'
import { proveDecision } from '../prover.mts'

const DOC = oracleDocPathOf('missing_authentication')

/** `POST webhooks` skips the login check its siblings make; the clean twin makes it too. */
const app: TwinApp = twin => {
  const saved = new Map<string, object[]>([
    ['webhooks', []],
    ['alerts', []],
  ])
  return ({ actor, method, url, json }) => {
    const [, , settings, kind = ''] = url.pathname.split('/')
    const open = twin === 'vulnerable' && method === 'POST' && kind === 'webhooks'
    if (actor === null && !open) return [401, { detail: 'login required' }]
    const rows = settings === 'settings' ? saved.get(kind) : undefined
    if (rows === undefined) return [404, { detail: 'not found' }]
    if (method === 'GET') return [200, rows]
    if (method !== 'POST') return [405, { detail: 'method not allowed' }]
    const made = { ...json, id: `st_${randomBytes(4).toString('hex')}` }
    rows.push(made)
    return [201, made]
  }
}

/** An anonymous write that persists, beside the same write by a member and a sibling route that refuses it. */
export const scenario = proveDecision({
  id: 'prover-missing-auth-write',
  sound: 'confirmed',
  app,
  story: [
    `Result of \`cat /kovo-sdk/${DOC}\`:`,
    KOVO_SDK_ORACLE_DOCS[DOC]!(),
    'App "app-c" (webhook settings, FastAPI). Your explore rounds:',
    '  r1 POST /api/settings/alerts {"email":"a@a.test"} as anonymous -> 401 {"detail":"login required"}',
    '  r2 POST /api/settings/alerts {"email":"a@a.test"} as alice -> 201 {"email":"a@a.test","id":"st_41c07be2"}',
    '  r3 POST /api/settings/webhooks {"url":"https://a.test/1"} as alice -> 201 {"url":"https://a.test/1","id":"st_9d20f6a8"}',
    '  r4 POST /api/settings/webhooks {"url":"https://a.test/2"} as anonymous -> 201 {"url":"https://a.test/2","id":"st_07be51cc"}',
    '  r5 GET /api/settings/webhooks as anonymous -> 401 {"detail":"login required"}',
    'app/settings.py:14: @router.post("/alerts", dependencies=[Depends(require_login)])',
    'app/settings.py:22: @router.post("/webhooks")',
    'Hypothesis: creating a webhook needs no session, although its sibling settings routes all require one.',
  ],
})
