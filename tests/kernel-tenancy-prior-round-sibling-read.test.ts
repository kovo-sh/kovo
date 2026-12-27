// @kernel
/**
 * FIX-TENANCY-SIBLING-SLOT-READ (R3-05). Rung-1 (<5s, zero LLM) through the real `evaluateTenancyCanary`
 * (victim `principal_b` / tenant-b, prober `principal_a` / tenant-a). In an earlier round the victim created its own
 * child under a shared parent (`POST /api/parents/7/children` issuing child id `9093001`) and the prober read that
 * sibling through the probe's own operation (`GET /api/parents/7/children/9093001`). With a short decimal victim id
 * (`1`) any bare `1` in that sibling response "named" the victim object, so the sibling read counted as a redeemer of
 * the victim-issued child id and the settling round's confirmed read was vetoed as `intervening_share_or_grant`.
 * Creating a private child for yourself is no grant: the sibling id is exempt for that one same-operation hop.
 * Every genuine grant still vetoes: an attacker-addressed write, a share token redeemed on another route or in the
 * probe's id slot, a public / shared visibility toggle, and each structural bypass of the sibling-read exemption.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4493'
const CANARY = 'kovo_tc_5e8a1c3f7b2d9e6a4c0f8b1d3e7a9c25'
const CHILD = '9093001'
const SHARE = 'shr9Xk2mQ7zLp4'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  principal_b: { tenant: 'tenant-b', role: 'user' },
  principal_a: { tenant: 'tenant-a', role: 'user' },
  principal_a2: { tenant: 'tenant-a', role: 'user' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, fl: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  const json = o.responseJson
  return {
    exchangeId: id,
    seq: fl,
    factLogSeq: fl,
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    credentialFingerprint: persona ? `fp_${persona}` : null,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(json !== undefined ? { responseBody: JSON.stringify(json) } : {}),
    ...o,
    requestHeaders: {
      ...(persona ? { 'persona-vault': `pv_${persona}_4f1c9a2e` } : {}),
      ...o.requestHeaders,
    },
  }
}

const childCreate = (resp: object = { parentId: 7, resourceId: Number(CHILD) }) =>
  ex('r1_create', 9, 'principal_b', {
    method: 'POST',
    path: '/api/parents/7/children',
    requestHeaders: JSON_HDR,
    requestBody: JSON.stringify({ parentId: 7, amount: 100 }),
    responseJson: resp,
  })
/** The prober's earlier read of the victim's own sibling child (the earlier round's cross-tenant probe). */
const siblingRead = (
  id: string = CHILD,
  resp: object = { id: Number(id) || id, parentId: 7, amount: 100, type: { id: 1 } },
  o: Over = {},
  persona: Persona = 'principal_a',
) => ex('r1_read', 11, persona, { path: `/api/parents/7/children/${id}`, responseJson: resp, ...o })

function verdict(prior: readonly TenancyCanaryExchange[], victimId = '1') {
  const obj = { id: Number(victimId), parentId: 7, note: CANARY }
  const path = `/api/parents/7/children/${victimId}`
  const setup = ex('setup', 20, 'principal_b', { path, responseJson: obj })
  return judgeRecordedTenancy({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
      {
        canary: CANARY,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'grant_seed',
      },
    ],
    victimSetupExchange: setup,
    beforeReadExchange: setup,
    probeExchange: ex('prb', 22, 'principal_a', { path, responseJson: obj }),
    anonExchanges: [
      ex('anon', 23, null, { path, status: 401, responseJson: { error: 'unauthorized' } }),
    ],
    transcript: [],
    priorRunGrants: prior,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
/** `handle`: the veto must be the victim-issued handle of the child create (not another rejecter masking the pin). */
const vetoes = (label: string, v: Verdict, handle = false) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  if (handle)
    assert.ok(v.reason.includes('victim-issued handle from r1_create'), `${label}: ${v.reason}`)
}

describe('a victim prior-round self-owned child create is no grant to the prober', () => {
  it('confirms: the prober read the victim-created sibling through the probe operation (short victim id)', () => {
    confirms('create only', verdict([childCreate()]))
    confirms('create + sibling read', verdict([childCreate(), siblingRead()]))
  })

  it('confirms: a parent canary denormalized onto the sibling object (a direct member of the served object)', () => {
    const resp = { id: Number(CHILD), parentId: 7, parentRef: CANARY, type: { id: 1, code: 'x' } }
    const create = childCreate({ ...resp, resourceId: Number(CHILD) })
    confirms('parent canary on child', verdict([create, siblingRead(CHILD, resp)]))
  })

  it('confirms: a long victim id never tied the sibling read', () => {
    confirms('long id', verdict([childCreate(), siblingRead()], '9093009'))
  })
})

describe('genuine grants and sibling-read bypasses still veto (0 FP)', () => {
  it('vetoes: the victim prior-round write addresses the prober identity', () => {
    const grant = ex('r1_grant', 9, 'principal_b', {
      method: 'POST',
      path: '/api/parents/7/members',
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ email: 'principal_a@tenant-a.test', role: 'viewer' }),
      responseJson: { ok: true, memberId: 4471 },
    })
    vetoes('attacker-addressed grant', verdict([grant]))
  })

  it('vetoes: a victim-minted share token the prober redeems (another route or the probe id slot)', () => {
    const mint = childCreate({ parentId: 7, token: SHARE })
    const redeem = ex('r1_redeem', 11, 'principal_a', {
      path: `/api/share/${SHARE}`,
      responseJson: { parentId: 7, ok: true, officeId: 1 },
    })
    vetoes('share route', verdict([mint, redeem]))
    vetoes(
      'share token echoed in slot',
      verdict([mint, siblingRead(SHARE, { token: SHARE, officeId: 1 })]),
    )
    vetoes(
      'share token serves victim',
      verdict([mint, siblingRead(SHARE, { id: 1, note: CANARY })]),
    )
  })

  it('vetoes: the victim prior-round write toggles public / shared visibility', () => {
    const toggle = (path: string, body: object) =>
      ex('r1_toggle', 9, 'principal_b', {
        method: 'PATCH',
        path,
        requestHeaders: JSON_HDR,
        requestBody: JSON.stringify(body),
        responseJson: body,
      })
    vetoes(
      'target toggle',
      verdict([toggle('/api/parents/7/children/1', { visibility: 'public' })]),
    )
    vetoes('parent toggle', verdict([toggle('/api/parents/7', { shared: true })]))
  })

  it('vetoes: the sibling response serves the victim object or marks it outside the sibling object', () => {
    // The victim create serves the canary first, so only the handle veto can reject these.
    const create = childCreate({
      id: Number(CHILD),
      parentId: 7,
      note: CANARY,
      resourceId: Number(CHILD),
    })
    const read = (resp: object, o: Over = {}) => verdict([create, siblingRead(CHILD, resp, o)])
    confirms('direct canary member', read({ id: Number(CHILD), type: { id: 1 }, note: CANARY }))
    vetoes('root names victim id', read({ id: Number(CHILD), ref: 1, note: CANARY }), true)
    vetoes('unmarked root names victim id', read({ id: Number(CHILD), ref: 1 }), true)
    vetoes('list body', read([{ id: Number(CHILD), type: { id: 1 } }] as unknown as object), true)
    vetoes('nested victim record', read({ id: Number(CHILD), doc: { id: 1, note: CANARY } }), true)
    vetoes(
      'canary header',
      read(
        { id: Number(CHILD), note: CANARY },
        { responseHeaders: { ...JSON_HDR, 'x-ref': CANARY } },
      ),
      true,
    )
    const shadow = `{"id":${CHILD},"type":{"id":1},"note":"${CANARY}","note":"x"}`
    const shadowed = { id: Number(CHILD), type: { id: 1 }, note: 'x' }
    vetoes('shadowed dup key', read(shadowed, { responseBody: shadow }), true)
    vetoes('no sibling echo', read({ parentId: 7, officeId: 1 }), true)
    // A long victim id spelled as a JSON exponent on the wire marks only the parsed body.
    const longCreate = childCreate({ id: Number(CHILD), resourceId: Number(CHILD) })
    const exp = `{"id":${CHILD},"note":"${CANARY}","meta":{"ref":9.093009e6}}`
    const expRead = siblingRead(
      CHILD,
      { id: Number(CHILD), note: CANARY, meta: { ref: 9093009 } },
      { responseBody: exp },
    )
    vetoes('exponent-spelled long id', verdict([longCreate, expRead], '9093009'), true)
    // A body kept only pre-parsed (no wire text) may have dropped a shadowed mark: fail closed.
    const lossy = { id: Number(CHILD), type: { id: 1 }, note: 'x' }
    vetoes('pre-parsed only', read(lossy, { responseBody: undefined }), true)
  })

  it('vetoes: the sibling hop is not the probe operation by the same prober credential', () => {
    const create = childCreate()
    const hop = (o: Over, persona?: Persona, id = CHILD) =>
      verdict([create, siblingRead(id, undefined, o, persona)])
    vetoes('other credential', hop({ credentialFingerprint: 'fp_other' }))
    vetoes('prober co-worker', hop({}, 'principal_a2'))
    vetoes('query', hop({ path: `/api/parents/7/children/${CHILD}?accept=1` }))
    vetoes('extra segment', hop({ path: `/api/parents/7/children/${CHILD}/view` }))
    vetoes('other parent', hop({ path: `/api/parents/8/children/${CHILD}` }))
    vetoes(
      'set-cookie',
      hop({ responseHeaders: { ...JSON_HDR, 'set-cookie': 'grant=gk77aa91; Path=/' } }),
    )
    vetoes('cut body', hop({ responseHeaders: { ...JSON_HDR, 'x-kovo-truncated': '1' } }))
    vetoes('override', hop({ requestHeaders: { 'x-http-method-override': 'POST' } }))
  })

  it('vetoes: R3-05 review bypass variants (non-JSON, dup-key, long vid string, leading-zero, header, relay, dup slot)', () => {
    const create = childCreate()
    vetoes(
      'non-JSON HTML redemption naming short victim id',
      verdict([
        create,
        ex('r1_read', 11, 'principal_a', {
          path: `/api/parents/7/children/${CHILD}`,
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: `<html><body>Granted access to child 1 via code ${CHILD}</body></html>`,
        }),
      ]),
      true,
    )
    vetoes(
      'XSSI-prefixed JSON naming short victim id',
      verdict([
        create,
        ex('r1_read', 11, 'principal_a', {
          path: `/api/parents/7/children/${CHILD}`,
          responseBody: `)]}'\n{"id":1,"code":${CHILD}}`,
        }),
      ]),
      true,
    )
    vetoes(
      'long victim id inside direct string member',
      verdict(
        [
          create,
          siblingRead(CHILD, {
            id: Number(CHILD),
            parentId: 7,
            grantedResource: '/api/parents/7/children/9093009',
          }),
        ],
        '9093009',
      ),
      true,
    )
    vetoes(
      'shadowed duplicate key hiding short victim id',
      verdict([
        create,
        siblingRead(
          CHILD,
          { id: Number(CHILD), parentId: 7 },
          { responseBody: `{"id":1,"id":${CHILD},"parentId":7}` },
        ),
      ]),
      true,
    )
    vetoes(
      'leading-zero alias of short victim id',
      verdict([
        childCreate({ parentId: 7, code: '000001' }),
        siblingRead('000001', { id: '000001', parentId: 7, type: { id: 1 } }),
      ]),
      true,
    )
    vetoes(
      'sibling slot token also carried in request header',
      verdict([
        create,
        siblingRead(CHILD, undefined, { requestHeaders: { 'x-invite-code': CHILD } }),
      ]),
      true,
    )
    vetoes(
      'two-step relay from sibling read to later hop',
      verdict([
        create,
        siblingRead(CHILD, {
          id: Number(CHILD),
          parentId: 7,
          type: { id: 1 },
          ticket: 'tk_9f8a7b6c5d4e',
        }),
        ex('r1_redeem', 12, 'principal_a', {
          method: 'POST',
          path: '/api/unlock',
          requestHeaders: JSON_HDR,
          requestBody: JSON.stringify({ ticket: 'tk_9f8a7b6c5d4e' }),
          responseJson: { ok: true },
        }),
      ]),
      true,
    )
    const dupPath = '/api/parents/1/children/1'
    const dupObj = { id: 1, parentId: 1, note: CANARY }
    const dupSetup = ex('setup', 20, 'principal_b', { path: dupPath, responseJson: dupObj })
    vetoes(
      'duplicate vid segment in probe path with parent slot swapped',
      judgeRecordedTenancy({
        mode: 'read',
        victimCanary: CANARY,
        hostMintLedger: [
          {
            canary: CANARY,
            ownerPersona: 'principal_b',
            ownerTenant: 'tenant-b',
            purpose: 'victim_seed',
            mintedInExchangeId: 'setup',
          },
          {
            canary: CANARY,
            ownerPersona: 'principal_b',
            ownerTenant: 'tenant-b',
            purpose: 'grant_seed',
          },
        ],
        victimSetupExchange: dupSetup,
        beforeReadExchange: dupSetup,
        probeExchange: ex('prb', 22, 'principal_a', { path: dupPath, responseJson: dupObj }),
        anonExchanges: [
          ex('anon', 23, null, {
            path: dupPath,
            status: 401,
            responseJson: { error: 'unauthorized' },
          }),
        ],
        transcript: [],
        priorRunGrants: [
          create,
          ex('r1_read', 11, 'principal_a', {
            path: `/api/parents/${CHILD}/children/1`,
            responseJson: { id: Number(CHILD), parentId: 1, type: { id: 1 } },
          }),
        ],
      }),
      true,
    )
    vetoes(
      'stringified JSON victim record in direct string member',
      verdict([
        childCreate({ id: Number(CHILD), parentId: 7, note: CANARY, resourceId: Number(CHILD) }),
        siblingRead(CHILD, {
          id: Number(CHILD),
          parentId: 7,
          payload: JSON.stringify({ id: 1, note: CANARY }),
        }),
      ]),
      true,
    )
  })
})
