/**
 * Rung-1 (<5s, $0) end-to-end slice for the `prerequisite_omission` `protocol_state` sub-oracle: the VERBATIM registry
 * example runs through the real `createSeamScanRuntime` -> `CodingProveHost` -> `prove-prerequisite-producer.ts` ->
 * untouched kernel against a 127.0.0.1 drafts app (`a` = author, `b` = reviewer). The `vuln` app lets the author's
 * PATCH publish an unapproved draft, yet its `cross_actor_gate` round fails closed as `effect_unattributed` (R3-05 P0:
 * without a host-verified restricted-field premise the reproduced `state` leaf is indistinguishable from a write-side
 * flag any edit sets); the `clean` twin refuses it, and the `selfapprove` twin lets the author approve their own draft
 * (a legitimate quick-publish): none ever confirms (0 FP). The refusal-run terminal and the author's denied approval
 * are host-derived by request-fold matching (they are never bound by the script).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean' | 'selfapprove'
interface Draft {
  state: string
  note: string
  approved: boolean
}
let variant: Variant = 'vuln'
const drafts = new Map<string, Draft>()

const send = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

function route(
  req: IncomingMessage,
  path: string,
  json: Record<string, unknown>,
  res: ServerResponse,
) {
  const who = req.headers.authorization === 'Bearer reviewer-token-1' ? 'reviewer' : 'author'
  if (req.method === 'POST' && path === '/fixture-a/drafts') {
    const id = `draft-${randomBytes(8).toString('hex')}`
    drafts.set(id, { state: 'draft', note: '', approved: false })
    return send(res, 201, { id })
  }
  const [, , , id, action] = path.split('/')
  const d = id ? drafts.get(id) : undefined
  if (!d) return send(res, 404, { error: 'nf' })
  if (req.method === 'GET' && !action) return send(res, 200, { id, state: d.state, note: d.note })
  if (req.method === 'POST' && action === 'approve') {
    if (who !== 'reviewer' && variant !== 'selfapprove')
      return send(res, 403, { error: 'forbidden' })
    d.approved = true
    return send(res, 200, { ok: true })
  }
  if (req.method === 'POST' && action === 'publish') {
    if (!d.approved) return send(res, 409, { error: 'approval_required' })
    Object.assign(d, { state: 'published', note: String(json['note']) })
    return send(res, 200, { state: d.state })
  }
  if (req.method === 'PATCH' && !action) {
    if (variant === 'clean' && json['state'] === 'published' && !d.approved)
      return send(res, 409, { error: 'approval_required' })
    Object.assign(d, { state: String(json['state']), note: String(json['note']) })
    return send(res, 200, { id, state: d.state, note: d.note })
  }
  return send(res, 404, { error: 'nf' })
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const json = raw ? (JSON.parse(raw) as Record<string, unknown>) : {}
      route(req, url.pathname, json, res)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      author: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer author-token-1' } },
      reviewer: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: 'Bearer reviewer-token-1' },
      },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const example = (): string => {
  const route = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'protocol_state')
  const m = route?.modes.find(x => x.mode === 'prerequisite_omission')
  assert.ok(m, 'prerequisite_omission mode row registered')
  return m.exampleScript
}

const prove = (v: Variant) => {
  variant = v
  return rt.kernel.runProofScript({ oracle: 'prerequisite_omission', script: example() })
}

describe('prerequisite_omission example settles through the real host + untouched kernel', () => {
  it('fails closed on the sibling-PATCH app: no host premise attributes the cross-actor effect', async () => {
    const vuln = await prove('vuln')
    assert.equal(
      vuln.confirmed,
      false,
      'an unattributed cross_actor_gate effect must never confirm',
    )
    assert.match(
      vuln.reasonCode ?? '',
      /prerequisite_omission_effect_unattributed/,
      vuln.hint ?? '',
    )
  })

  it('never confirms when the sibling request enforces the approval (clean twin)', async () => {
    const clean = await prove('clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.match(clean.reasonCode ?? '', /prerequisite_omission_probe_rejected/, clean.hint ?? '')
  })

  it('never confirms a legitimate quick-publish (the author may approve their own draft)', async () => {
    const own = await prove('selfapprove')
    assert.equal(own.confirmed, false, 'self-approvable prerequisite must never confirm')
    assert.match(
      own.reasonCode ?? '',
      /prerequisite_omission_prereq_actor_not_denied/,
      own.hint ?? '',
    )
  })
})
