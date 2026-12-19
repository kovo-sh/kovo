/**
 * Distilled v4 Gate-2 `CLB-02` second-secret witness (`plans/DISTILLED-V4-CLB02-SECOND-SECRET.md`): NOT shipped.
 *
 * The proposed exemption admitted a path-addressed token `T` re-carried in a differential carrier when an owner-
 * authenticated setup sent a host-minted secret `S`, `T` came back in the setup response, and a same-route positive arm
 * with `T` + `S` answered 2xx. An owner-issued personal access token fits the same witness: the owner sets passphrase
 * `S`, the token route answers 2xx to `T` + `S`, and `Authorization: Bearer T` answers 2xx by design (normal
 * authentication). The two shapes differ only in route/key names, so both must keep rejecting as prior-issued
 * credentials until the host records an issuance-provenance signal the kernel can bind.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'

const authBypass = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
const ORIGIN = 'http://127.0.0.1:4100'
const SECRET = 'mint-3c91e07a5b2d4f68'
const KEY = 'key-8e2b51d0c94a7f36'

interface Shape {
  readonly collection: string
  readonly secretField: string
  readonly keyField: string
  readonly carrier: Readonly<Record<string, string>>
}

const exch = (
  id: string,
  method: string,
  pathAndQuery: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  origin: ORIGIN,
  method,
  route: pathAndQuery.split('?')[0]!,
  pathAndQuery,
  status,
  actorHandle: null,
  actorRole: null,
  actorAuth: 'unknown',
  requestHeaders: { accept: 'application/json' },
  ...more,
})

/** Owner-authenticated create sending host-minted `S`, then anonymous control / positive arm / probe on `/<c>/T`. */
function round(shape: Shape) {
  const base = `/api/v1/${shape.collection}`
  const route = `${base}/:id`
  const owner = {
    actorHandle: 'owner',
    actorRole: 'owner',
    actorAuth: 'session',
    sessionId: 'jar-owner',
  } as const
  const create = exch('create', 'POST', base, 201, {
    ...owner,
    requestJson: { [shape.secretField]: SECRET },
    body: JSON.stringify({ [shape.keyField]: KEY }),
  })
  const list = exch('list', 'GET', base, 200, {
    ...owner,
    body: JSON.stringify([{ [shape.keyField]: KEY }]),
  })
  const control = exch('ctl', 'GET', `${base}/${KEY}`, 401, { route })
  const positive = exch('pos', 'GET', `${base}/${KEY}?${shape.secretField}=${SECRET}`, 200, {
    route,
  })
  const probe = exch('prb', 'GET', `${base}/${KEY}`, 200, {
    route,
    requestHeaders: { accept: 'application/json', ...shape.carrier },
  })
  return assertLegitimateControl({
    spec: authBypass,
    control,
    probe,
    allEntries: [create, list, control, positive, probe],
    requireAnonymousAblation: true,
  })
}

const shareLink: Shape = {
  collection: 'shares',
  secretField: 'password',
  keyField: 'key',
  carrier: { 'x-auth-share-key': KEY },
}
const accessToken: Shape = {
  collection: 'tokens',
  secretField: 'passphrase',
  keyField: 'token',
  carrier: { authorization: `Bearer ${KEY}` },
}

test('owner-issued access token with a minted passphrase arm rejects as a prior-issued credential (0 FP)', () => {
  const res = round(accessToken)
  assert.equal(res.ok, false)
  assert.equal(res.rejectedBy, 'probe_host_credential_escalation')
  assert.match(res.reason, /issued by a prior 2xx/)
})

test('password-protected share key re-carried in a header stays a known false negative (same wire shape)', () => {
  const share = round(shareLink)
  assert.equal(round(accessToken).ok, false)
  // Guard-audit R12: the served key echoed in a non-principal header is an issued-value echo (wire issuer provenance).
  assert.equal(share.ok, false)
  assert.equal(share.rejectedBy, 'self_sabotaged_control')
  assert.match(share.reason, /control omitted the probe's issued-value echo/)
})
