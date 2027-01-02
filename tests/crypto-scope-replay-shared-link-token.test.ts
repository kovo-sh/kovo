// @kernel @fixes qa-lane-d2-hydrate3-issued-link-token
/**
 * `cryptographic_scope_replay` credits a signed resource only when the source exchange ISSUED the replayed artifact for
 * it. A link that is merely presented (a workspace-wide share token) names no resource, even when the response echoes it
 * or embeds an unrelated signed URL. Every case runs end to end through the terminal oracle registry.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'qa-lane-d2-shared-link-signing-key-0123456789'
const ORIGIN = 'https://api.example.test'
const LINK = 'workspace-link-0001'
const R_A1 = '/orgs/org-a/reports/r-a1'
const R_A2 = '/orgs/org-a/reports/r-a2'
const R_B7 = '/orgs/org-b/reports/r-b7'
const A1 = { id: 'r-a1', tenantId: 'org-a', title: 'Org A ledger', totalCents: 120_000 }
const A2 = { id: 'r-a2', tenantId: 'org-a', title: 'Org A budget', totalCents: 340_000 }
const B7 = { id: 'r-b7', tenantId: 'org-b', title: 'Org B payroll', totalCents: 9_850_000 }

type Actor = ImpactStep['actor']
const ANON: Actor = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null }
const MEMBER_A: Actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
}
const MEMBER_B: Actor = { ...MEMBER_A, handle: 'member_b', tenant: 'org-b' }

type Ex = Pick<ImpactStep, 'status' | 'json' | 'requestHeaders' | 'responseHeaders'> & {
  path: string
  method?: string
  actor?: Actor
  requestBody?: string
}
function entry(id: string, ts: number, x: Ex): HostTranscriptEntry {
  const actor = x.actor ?? ANON
  const auth: Record<string, string> = actor.handle
    ? { authorization: `Bearer session-${actor.handle}` }
    : {}
  const step: ImpactStep = {
    id,
    arm: id === 'tamper-ctl' ? 'control' : 'probe',
    method: x.method ?? 'GET',
    status: x.status,
    actor,
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    requestHeaders: { ...auth, ...x.requestHeaders },
    ...(x.requestBody === undefined ? {} : { requestBody: x.requestBody }),
    ...(x.json === undefined ? {} : { json: x.json, body: JSON.stringify(x.json) }),
    ...(x.responseHeaders ? { responseHeaders: x.responseHeaders } : {}),
  }
  const base = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: actor.handle,
    cleanSession: true,
    origin: ORIGIN,
  } as HostTranscriptEntry
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
/** Tampered-link 403 control, the source exchange, then the same link replayed on `target`. */
function verdict(o: {
  src: Ex
  actor?: Actor
  key?: string
  target?: { path: string; json: unknown }
}) {
  const { path, json } = o.target ?? { path: R_A2, json: A2 }
  const [actor, key] = [o.actor ?? ANON, o.key ?? 'sig']
  const entries = [
    entry('seed-b', 1, {
      status: 201,
      method: 'POST',
      path: '/orgs/org-b/reports',
      actor: MEMBER_B,
      json: B7,
    }),
    entry('tamper-ctl', 2, {
      status: 403,
      path: `${path}?${key}=tampered-link`,
      actor,
      json: { error: 'invalid_signature' },
    }),
    entry('issue', 3, { actor, ...o.src }),
    entry('replay', 4, { status: 200, path: `${path}?${key}=${LINK}`, actor, json }),
  ]
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'cryptographic_scope_replay',
      rawInput: {
        tamperedSignatureControl: 'tamper-ctl',
        sourceValidIssuance: 'issue',
        replayedAcceptance: 'replay',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}
function assertSharedLinkRejects(res: ReturnType<typeof verdict>, label: string): void {
  assert.equal(res.confirmed, false, label)
  assert.equal(res.reason, 'same_principal_not_replay', label)
}
const SHARE = { status: 200, method: 'POST', path: `${R_A1}/share`, actor: MEMBER_A } as const

describe('FP pins: a presented link is never an issued per-resource link', () => {
  for (const actor of [ANON, MEMBER_A])
    for (const key of ['token', 'sig']) {
      const who = `${actor.handle ?? 'anonymous'} ?${key}=`
      const presented = { status: 200, path: `${R_A1}?${key}=${LINK}` }

      test(`workspace-wide link valid on r-a1 and r-a2 -> rejects (${who})`, () => {
        assertSharedLinkRejects(verdict({ actor, key, src: { ...presented, json: A1 } }), who)
      })

      test(`r-a1 embeds an unrelated signed URL -> rejects (${who})`, () => {
        const json = { ...A1, downloadUrl: `${R_A1}/pdf?sig=OTHER_SIG` }
        assertSharedLinkRejects(verdict({ actor, key, src: { ...presented, json } }), who)
      })

      test(`r-a1 echoes its own presented link -> rejects (${who})`, () => {
        for (const field of ['selfUrl', 'url', 'signedUrl']) {
          const json = { ...A1, [field]: `${R_A1}?${key}=${LINK}` }
          assertSharedLinkRejects(verdict({ actor, key, src: { ...presented, json } }), field)
        }
      })
    }

  test('the link reached the source in another request slot and is echoed back -> rejects', () => {
    const json = { ...A1, signedUrl: `${R_A1}?sig=${LINK}` }
    const slots: Record<string, Ex> = {
      'other query key': { status: 200, path: `${R_A1}?share=${LINK}`, json },
      'path segment': { status: 200, path: `/s/${LINK}/reports/r-a1`, json },
      cookie: { status: 200, path: R_A1, requestHeaders: { cookie: `a=1; share=${LINK}` }, json },
      'json body': {
        ...SHARE,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ link: { url: `${ORIGIN}${R_A1}?sig=${LINK}` } }),
        json,
      },
      'form body': {
        ...SHARE,
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: `a=1&share=${LINK}`,
        json,
      },
    }
    for (const [label, src] of Object.entries(slots))
      assertSharedLinkRejects(verdict({ src }), label)
  })

  test('a PRG Location that only forwards the presented link -> rejects', () => {
    const src = {
      ...SHARE,
      status: 303,
      path: `${R_A1}/open?sig=${LINK}`,
      responseHeaders: { location: `${R_A1}?sig=${LINK}` },
    }
    assertSharedLinkRejects(verdict({ src }), 'forwarded link')
  })
})

describe('TP twins: a link issued for one resource, or crossing tenants, still confirms', () => {
  test('POST share issues a signed URL for r-a1, replayed on r-a2 -> confirms', () => {
    for (const src of [
      { ...SHARE, json: { signedUrl: `${ORIGIN}${R_A1}?sig=${LINK}` } },
      {
        ...SHARE,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ expiresIn: 3600, note: 'r-a1' }),
        json: { signedUrl: `${R_A1}?sig=${LINK}` },
      },
    ]) {
      const res = verdict({ src })
      assert.equal(res.confirmed, true, res.reason)
    }
  })

  test('PRG 303 Location issues a signed link for r-a1, replayed on r-a2 -> confirms', () => {
    const res = verdict({
      src: { ...SHARE, status: 303, responseHeaders: { location: `${R_A1}?sig=${LINK}` } },
    })
    assert.equal(res.confirmed, true, res.reason)
  })

  test('an org-a link presented on an org-b report -> confirms', () => {
    for (const actor of [ANON, MEMBER_A]) {
      const res = verdict({
        actor,
        src: { status: 200, path: `${R_A1}?sig=${LINK}`, json: A1 },
        target: { path: R_B7, json: B7 },
      })
      assert.equal(res.confirmed, true, res.reason)
    }
  })
})
