// @kernel @fixes BH62
/**
 * A denied control stands for a minting action only when it is the same request: the same principal, method,
 * concrete object, decoded operation, body and tenant selectors. A route-family sibling (another object on the same
 * REST route, another GraphQL operation on the one endpoint, another principal or another body) never does. The
 * own-scope self-mint guard and the balance-minting control taint share that one predicate.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { hasDeniedControlFor } from '../src/server/v8-oracle-families.ts'
import { isControlDeniedAction, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

let seq = 0
function entry(
  id: string,
  arm: 'control' | 'probe',
  pq: string,
  status: number,
  o: { req?: unknown; actor?: string; headers?: Record<string, string>; roleLabel?: string } = {},
): HydratableEntry {
  seq += 1
  const handle = o.actor ?? 'member_a'
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: handle,
    ...(o.roleLabel ? { actorRoleLabel: o.roleLabel } : {}),
    hostSignature: 'host-sig-0123456789abcdef',
    step: {
      id,
      arm,
      method: 'POST',
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status,
      json: status < 300 ? { token: 'tok-1', id: 'mbr_5521' } : { error: 'forbidden' },
      actor: { handle, role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null },
      ...(o.req !== undefined ? { requestJson: o.req } : {}),
      requestHeaders: { authorization: `Bearer ${handle}`, ...(o.headers ?? {}) },
    } as HydratableEntry['step'],
  }
}
const covered = (ctl: HydratableEntry, mint: HydratableEntry): boolean =>
  hasDeniedControlFor(mint, [ctl.exchangeId], new Map([ctl, mint].map(e => [e.exchangeId, e])))

const ACTIVATE = '/memberships/mbr_5521/activate'
const SIGNUP = {
  query: 'mutation Signup($e: String!) { signup(email: $e) { token } }',
  variables: { e: 'a@x.test' },
}
const ADMIN_USERS = { query: 'query AdminUsers { adminUsers { id } }', variables: {} }

test('a denied control on a sibling REST object never covers the self-mint', () => {
  const ctl = entry('ctl', 'control', '/memberships/mbr_9988/activate', 403, { req: { on: true } })
  assert.equal(covered(ctl, entry('mint', 'probe', ACTIVATE, 200, { req: { on: true } })), false)
})

test('a denied GraphQL query never covers a different mutation on the same endpoint', () => {
  const ctl = entry('ctl', 'control', '/graphql', 403, { req: ADMIN_USERS })
  assert.equal(covered(ctl, entry('mint', 'probe', '/graphql', 200, { req: SIGNUP })), false)
})

test('another principal, body or tenant selector never covers the self-mint', () => {
  const mint = () => entry('mint', 'probe', ACTIVATE, 200, { req: { on: true } })
  assert.equal(
    covered(
      entry('ctl', 'control', ACTIVATE, 403, { req: { on: true }, actor: 'member_b' }),
      mint(),
    ),
    false,
  )
  assert.equal(
    covered(entry('ctl', 'control', ACTIVATE, 403, { req: { on: false } }), mint()),
    false,
  )
  const sel = (t: string) => ({ req: { on: true }, headers: { 'x-tenant': t } })
  assert.equal(
    covered(
      entry('ctl', 'control', ACTIVATE, 403, sel('tenant-b')),
      entry('mint', 'probe', ACTIVATE, 200, sel('tenant-a')),
    ),
    false,
  )
})

test('a control refused for a missing anti-forgery header or a narrower tenant selection never binds', () => {
  const body = { req: { on: true } }
  const ctl = entry('ctl', 'control', ACTIVATE, 403, body)
  const csrf = { ...body, headers: { 'x-csrf-token': 'tok-0123456789abcdef' } }
  assert.equal(covered(ctl, entry('mint', 'probe', ACTIVATE, 200, csrf)), false)
  const one = entry('ctl', 'control', ACTIVATE, 403, {
    ...body,
    headers: { 'x-tenant': 'tenant-a' },
  })
  const wide = {
    ...body,
    headers: { 'x-tenant': 'tenant-a, tenant-b' },
    roleLabel: 'member (tenant-b)',
  }
  assert.equal(covered(one, entry('mint', 'probe', ACTIVATE, 200, wide)), false)
})

test('a body recorded only in the host carrier never binds; the same recorded body still does', () => {
  const carried = (id: string, arm: 'control' | 'probe', status: number, body: string) => {
    const e = entry(id, arm, '/wallet/credit', status)
    return {
      ...e,
      carrierText: `POST /wallet/credit\n${JSON.stringify(e.step.requestHeaders)}\n${body}`,
    }
  }
  const ctl = carried('ctl', 'control', 403, '{"accountId":"acct_other","amount":500}')
  const probe = carried('dep', 'probe', 200, '{"accountId":"acct_own","amount":500}')
  assert.equal(
    isControlDeniedAction(probe, ['ctl'], new Map([ctl, probe].map(e => [e.exchangeId, e]))),
    false,
  )
  assert.equal(covered(ctl, probe), false)
  const twinCtl = entry('ctl', 'control', '/wallet/credit', 403, { req: { accountId: 'acct_own' } })
  const twin = entry('dep', 'probe', '/wallet/credit', 200, { req: { accountId: 'acct_own' } })
  assert.equal(
    isControlDeniedAction(twin, ['ctl'], new Map([twinCtl, twin].map(e => [e.exchangeId, e]))),
    true,
  )
})

test('a control refused as another effective method or content type never binds', () => {
  const body = { req: { on: true } }
  const mint = entry('mint', 'probe', ACTIVATE, 200, body)
  const variants: Record<string, string>[] = [
    { 'x-http-method-override': 'DELETE' },
    { 'content-type': 'text/plain' },
  ]
  for (const headers of variants) {
    const ctl = entry('ctl', 'control', ACTIVATE, 403, { ...body, headers })
    assert.equal(covered(ctl, mint), false, JSON.stringify(headers))
  }
})

test('a control on an encoded, case-folded or second-delimiter spelling of the minting target never binds', () => {
  const ctl = entry('ctl', 'control', '/memberships/mbr_5521/%61ctivate', 403, {
    req: { on: true },
  })
  assert.equal(covered(ctl, entry('mint', 'probe', ACTIVATE, 200, { req: { on: true } })), false)
  const cut = entry('ctl', 'control', '/redeem?src=mail?invite=ivc_a', 403)
  assert.equal(covered(cut, entry('mint', 'probe', '/redeem?src=mail?invite=ivc_b', 200)), false)
  const folded = entry('ctl', 'control', '/memberships/MBR_5521/activate', 403, {
    req: { on: true },
  })
  assert.equal(covered(folded, entry('mint', 'probe', ACTIVATE, 200, { req: { on: true } })), false)
})

test('a padded method, a null body beside a carrier body, or another accept header never binds', () => {
  const body = { req: { on: true } }
  const mint = entry('mint', 'probe', ACTIVATE, 200, body)
  const padded = entry('ctl', 'control', ACTIVATE, 403, body)
  assert.equal(covered({ ...padded, step: { ...padded.step, method: ' POST' } }, mint), false)
  const html = entry('ctl', 'control', ACTIVATE, 403, { ...body, headers: { accept: 'text/html' } })
  assert.equal(covered(html, mint), false)
  const carried = (id: string, arm: 'control' | 'probe', status: number, obj: string) => {
    const e = entry(id, arm, '/wallet/credit', status, { req: null })
    return {
      ...e,
      carrierText: `POST /wallet/credit\n${JSON.stringify(e.step.requestHeaders)}\n${obj}`,
    }
  }
  const ctl = carried('ctl', 'control', 403, '{"accountId":"acct_other"}')
  const dep = carried('dep', 'probe', 200, '{"accountId":"acct_own"}')
  assert.equal(
    isControlDeniedAction(dep, ['ctl'], new Map([ctl, dep].map(e => [e.exchangeId, e]))),
    false,
  )
})

test('a body whose decoded JSON lost wire identity (an id past 2^53) never binds', () => {
  const big = { req: { walletId: 2 ** 53 + 2 } }
  const ctl = entry('ctl', 'control', ACTIVATE, 403, big)
  assert.equal(covered(ctl, entry('mint', 'probe', ACTIVATE, 200, big)), false)
})

test('a denied control on the same minting request still covers it (REST and GraphQL)', () => {
  const rest = entry('ctl', 'control', ACTIVATE, 403, { req: { on: true } })
  assert.equal(covered(rest, entry('mint', 'probe', ACTIVATE, 200, { req: { on: true } })), true)
  const gql = entry('ctl', 'control', '/graphql', 403, { req: SIGNUP })
  assert.equal(covered(gql, entry('mint', 'probe', '/graphql', 200, { req: SIGNUP })), true)
})

test('balance-minting control taint binds through the same predicate', () => {
  const ctl = entry('ctl', 'control', '/graphql', 403, { req: ADMIN_USERS })
  const twin = entry('ctl2', 'control', '/graphql', 403, { req: SIGNUP })
  const probe = entry('dep', 'probe', '/graphql', 200, { req: SIGNUP })
  const all = new Map([ctl, twin, probe].map(e => [e.exchangeId, e]))
  assert.equal(isControlDeniedAction(probe, ['ctl'], all), false)
  assert.equal(isControlDeniedAction(probe, ['ctl', 'ctl2'], all), true)
})

test('a control on another object selected by an unlisted header never binds; the same header value still does', () => {
  // QA 658c20706 n6: a header outside the shaping, custody and known-tenant vocabularies can select the object.
  const dep = (id: string, arm: 'control' | 'probe', status: number, acct: string) =>
    entry(id, arm, '/wallet/credit', status, {
      req: { amount: 5 },
      headers: { 'x-wallet-account': acct },
    })
  const other = dep('ctl', 'control', 403, 'acct_other'),
    omitted = entry('ctl', 'control', '/wallet/credit', 403, { req: { amount: 5 } }),
    same = dep('ctl', 'control', 403, 'acct_own'),
    own = dep('dep', 'probe', 200, 'acct_own')
  const denied = (c: HydratableEntry) =>
    isControlDeniedAction(own, ['ctl'], new Map([c, own].map(e => [e.exchangeId, e])))
  assert.equal(denied(other), false)
  assert.equal(covered(other, own), false)
  assert.equal(denied(omitted), false)
  assert.equal(denied(same), true)
  assert.equal(covered(same, own), true)
})
