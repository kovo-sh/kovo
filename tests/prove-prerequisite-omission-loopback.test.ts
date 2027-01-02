/**
 * Rung-1 (<5s, $0) end-to-end slice for the `prerequisite_omission` `protocol_state` sub-oracle: the VERBATIM registry
 * example runs through the real `createSeamScanRuntime` -> `CodingProveHost` -> `prove-prerequisite-producer.ts` ->
 * untouched kernel against a 127.0.0.1 drafts app (`a` = author, `b` = reviewer) whose OpenAPI document marks the
 * draft `state` readOnly. The `vuln` app lets the author's PATCH write `state` and publish an unapproved draft: the
 * example confirms through the kernel's ONLY confirming boundary (the host-verified restricted-field premise). The
 * `clean` twin refuses the PATCH; the `flag` twin honours readOnly but sets a server-maintained `edited` flag on
 * every write (R3-05 P0 kernel-r305-dj-cw-s1b: a write-side flag never stands in for the gated effect); the `editable`
 * twin's schema leaves `state` writable (no restricted-field premise): none ever confirms (0 FP). R3-05 P0 pmr-32b290248004: the retired cross-actor-gate / conserved-cost boundaries (which the kernel
 * can only reject `effect_unattributed`) are refused up front as a param gap, never offered as a dead round. The
 * refusal-run terminal is host-derived by request-fold matching (never bound by the script).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean' | 'flag' | 'editable'
interface Draft {
  state: string
  edited: boolean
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
  if (req.method === 'GET' && path === '/fixture-a/openapi.json')
    return send(res, 200, variant === 'editable' ? EDITABLE : OPENAPI)
  if (req.method === 'POST' && path === '/fixture-a/drafts') {
    const id = `draft-${randomBytes(8).toString('hex')}`
    drafts.set(id, { state: 'draft', edited: false, approved: false })
    return send(res, 201, { id })
  }
  const [, , , id, action] = path.split('/')
  const d = id ? drafts.get(id) : undefined
  if (!d) return send(res, 404, { error: 'nf' })
  if (req.method === 'GET' && !action)
    return send(res, 200, { id, state: d.state, edited: d.edited })
  if (req.method === 'POST' && action === 'approve') {
    if (who !== 'reviewer') return send(res, 403, { error: 'forbidden' })
    d.approved = true
    return send(res, 200, { ok: true })
  }
  if (req.method === 'POST' && action === 'publish') {
    if (!d.approved) return send(res, 409, { error: 'approval_required' })
    Object.assign(d, { state: 'published', edited: true })
    return send(res, 200, { state: d.state })
  }
  if (req.method === 'PATCH' && !action) {
    if (variant === 'clean' && json['state'] === 'published' && !d.approved)
      return send(res, 409, { error: 'approval_required' })
    // The `flag` twin honours the readOnly `state` yet stamps `edited` on every write.
    if (variant !== 'flag' && typeof json['state'] === 'string') d.state = json['state']
    d.edited = true
    return send(res, 200, { id, state: d.state, edited: d.edited })
  }
  return send(res, 404, { error: 'nf' })
}

const OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'drafts', version: '1' },
  paths: {
    '/fixture-a/drafts/{id}': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  state: { type: 'string', readOnly: true },
                  title: { type: 'string' },
                },
              },
            },
          },
        },
        responses: { '200': { description: 'ok' } },
      },
    },
  },
}
/** The `editable` twin documents `state` as an ordinary writable field (no restricted-field premise to bind). */
const EDITABLE = JSON.parse(
  JSON.stringify(OPENAPI).replace(',"readOnly":true', ''),
) as typeof OPENAPI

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
  const route = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'prerequisite_omission')
  const m = route?.modes.find(x => x.mode === 'prerequisite_omission')
  assert.ok(m, 'prerequisite_omission mode row registered')
  return m.exampleScript
}

const prove = (v: Variant, script = example(), args: Readonly<Record<string, unknown>> = {}) => {
  variant = v
  return rt.kernel.runProofScript({ oracle: 'prerequisite_omission', script, args })
}

/** The example without its `leafPath` param (a missing leaf witness). */
const withoutLeafPath = (): string => {
  const ex = example()
  const param = "leafPath: 'state', "
  assert.equal(ex.split(param).length, 2, 'the example names its leafPath param once')
  return ex.replace(param, '')
}

/** The example (its probe is the omission) with the refusal's terminal sent as the script's one unnamed control. */
const primitiveSlots = (): string => {
  const ex = example()
  const terminal = "kovo.control('terminal', "
  assert.equal(
    ex.split(terminal).length,
    3,
    'one terminal in the refusal run, one in the control run',
  )
  assert.ok(ex.indexOf(terminal) < ex.indexOf('kovo.probe('), 'the refusal runs before the probe')
  return ex.replace(terminal, 'kovo.control(')
}

/** The params the example passes to its probe, for a round that names every slot and marks no probe. */
const NAMED_ARGS = { leafPath: 'state', restrictedWritePath: 'state' }
/** The example with its omission sent under its own slot name, between the same two reads. */
const namedSlots = (): string => {
  const ex = example()
  const marked = /^await kovo\.probe\((.+), \{\n {2}observe: (read\(id\)),\n[\s\S]*?^\}\)$/m.exec(
    ex,
  )
  assert.ok(marked, ex)
  const [block, omission, observe] = marked
  const read = (slot: string) => `await kovo.control('${slot}', ${observe})`
  const named = [
    read('beforeRead'),
    `await kovo.control('omission', ${omission})`,
    read('afterRead'),
  ]
  return ex.replace(block, () => named.join('\n'))
}

describe('prerequisite_omission reads the arms a round marked as probe and control', () => {
  it('confirms on the vulnerable app exactly like the named slots', async () => {
    for (const vuln of [
      await prove('vuln', primitiveSlots()),
      await prove('vuln', namedSlots(), NAMED_ARGS),
    ])
      assert.equal(vuln.confirmed, true, JSON.stringify({ rc: vuln.reasonCode, h: vuln.hint }))
  })

  for (const twin of ['clean', 'flag', 'editable'] as const)
    it(`never confirms on the ${twin} twin (0 FP)`, async () => {
      const named = await prove(twin, namedSlots(), NAMED_ARGS)
      const marked = await prove(twin, primitiveSlots())
      assert.equal(named.confirmed, false)
      assert.equal(marked.confirmed, false)
      assert.equal(marked.reasonCode, named.reasonCode, marked.hint ?? '')
    })
})

describe('prerequisite_omission example settles through the real host + untouched kernel', () => {
  it('confirms on the app whose sibling PATCH writes the readOnly state (restricted-field premise)', async () => {
    const vuln = await prove('vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify({ rc: vuln.reasonCode, h: vuln.hint }))
  })

  it('never confirms when the sibling request enforces the approval (clean twin)', async () => {
    const clean = await prove('clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.match(clean.reasonCode ?? '', /prerequisite_omission_probe_rejected/, clean.hint ?? '')
  })

  it('never confirms when the omission only reproduces a write-side flag every edit sets', async () => {
    const flag = await prove('flag')
    assert.equal(
      flag.confirmed,
      false,
      'a write-side flag must never stand in for the gated effect',
    )
    assert.match(
      flag.reasonCode ?? '',
      /prerequisite_omission_effect_path_mismatch/,
      flag.hint ?? '',
    )
  })

  it('never confirms when the schema documents the written field as editable (no restricted premise)', async () => {
    const open = await prove('editable')
    assert.equal(open.confirmed, false, 'an editable field must never confirm')
    assert.match(
      open.reasonCode ?? '',
      /prerequisite_omission_restricted_premise_missing/,
      open.hint ?? '',
    )
  })

  for (const boundary of ['cross_actor_gate', 'cost_bypass', 'restricted_transition_premise']) {
    it(`refuses params.boundary ${boundary} up front (no dead round the kernel can only reject)`, async () => {
      const res = await prove('vuln', example(), { boundary })
      assert.equal(res.confirmed, false)
      assert.match(res.reasonCode ?? '', /protocol_state_param_malformed/, res.hint ?? '')
      assert.doesNotMatch(res.reasonCode ?? '', /effect_unattributed/)
    })
  }

  it('refuses a round with no leaf witness up front (the restricted premise binds the leaf)', async () => {
    const res = await prove('vuln', withoutLeafPath())
    assert.equal(res.confirmed, false)
    assert.match(res.reasonCode ?? '', /protocol_state_param_malformed/, res.hint ?? '')
  })
})
