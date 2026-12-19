/**
 * @kernel guarded `401` denial gap: a same-principal 2xx read between the member sibling `401` and the probe may be an
 * in-session step-up (a one-time code carried by a GET), so the `401` is no longer a role-denial witness. Only the
 * post-denial `alive` witness itself is exempt, and only as an input-free read (no query, no body, the `401`'s
 * non-credential header plane). Clean twins without the in-window read, or with it after the probe, still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const CASE_ID = 'r305-h3-p10-rbac-401-gap-fp'
const GAP = 'sibling_401_denial_unguarded'

interface C32Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
interface PinDoc {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c32Pins: readonly C32Pin[]
}

const doc = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as PinDoc
const pinOf = (side: 'fp' | 'tp'): C32Pin => doc.c32Pins.find(p => p.side === side)!
const verdict = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))

/** The clean twin with its transcript rows rewritten by `edit` (and `extra` rows appended). */
function twin(
  edit: (e: IntraTenantRbacExchange) => IntraTenantRbacExchange,
  extra: readonly IntraTenantRbacExchange[] = [],
): IntraTenantRbacInput {
  const tp = pinOf('tp').input
  return { ...tp, transcript: [...(tp.transcript ?? []).map(edit), ...extra] }
}
const aliveRow = (): IntraTenantRbacExchange =>
  (pinOf('tp').input.transcript ?? []).find(e => e.exchangeId === 'member_alive')!
const stepUpRead = (seq: number): IntraTenantRbacExchange => ({
  ...aliveRow(),
  exchangeId: 'member_stepup_read',
  seq,
  path: '/api/v1/account?code=123456',
  responseJson: { ok: true },
})

test('@kernel guarded 401 gap corpus pin: in-window member 2xx read rejects, clean twin confirms', () => {
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.ok(doc.covers.files.includes('src/server/kernel/oracles/intra-tenant-rbac-principal.ts'))
  const fp = verdict(pinOf('fp').input)
  assert.equal(fp.confirmed, false, 'FP pin must reject')
  assert.equal(fp.rejectedBy, GAP, fp.reason)
  assert.equal(pinOf('fp').expectedRejectedBy, GAP)
  const tp = verdict(pinOf('tp').input)
  assert.equal(tp.confirmed, true, `clean twin must confirm: ${tp.rejectedBy}: ${tp.reason}`)
})

test('@kernel guarded 401 gap: the same 2xx read after the probe stays outside the window', () => {
  const r = verdict(twin(e => e, [stepUpRead(9)]))
  assert.equal(r.confirmed, true, `${r.rejectedBy}: ${r.reason}`)
})

test('@kernel guarded 401 gap: an input-bearing alive witness is itself a possible step-up', () => {
  const withQuery = verdict(
    twin(e => (e.exchangeId === 'member_alive' ? { ...e, path: `${e.path}?code=123456` } : e)),
  )
  assert.equal(withQuery.confirmed, false, 'alive read carrying a query must reject')
  assert.equal(withQuery.rejectedBy, GAP, withQuery.reason)
  const withHeader = verdict(
    twin(e =>
      e.exchangeId === 'member_alive'
        ? { ...e, requestHeaders: { ...e.requestHeaders, 'x-one-time-code': '123456' } }
        : e,
    ),
  )
  assert.equal(withHeader.confirmed, false, 'alive read with an extra non-credential header')
  assert.equal(withHeader.rejectedBy, GAP, withHeader.reason)
  const withBody = verdict(
    twin(e => (e.exchangeId === 'member_alive' ? { ...e, requestBody: { otp: '123456' } } : e)),
  )
  assert.equal(withBody.confirmed, false, 'alive read carrying a request body')
  assert.equal(withBody.rejectedBy, GAP, withBody.reason)
})
