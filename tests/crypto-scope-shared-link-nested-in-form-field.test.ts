// @kernel @fixes c60-2caac25e38
/**
 * `cryptographic_scope_replay`: a shared link the source request carried inside a nested encoding (a form field, a query
 * value, double percent-encoding, JSON-in-form) is echoed by the response, never issued by it. Every case runs end to
 * end through the terminal oracle registry.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'c60-2caac25e38-nested-link-signing-key-0123456789'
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

const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const SHARED_URL = `${ORIGIN}${R_A1}?sig=${LINK}`
const ENC = encodeURIComponent(SHARED_URL)
const ECHO = { signedUrl: SHARED_URL }
const form = (requestBody: string): Ex => ({
  ...SHARE,
  requestHeaders: FORM,
  requestBody,
  json: ECHO,
})
const jsonField = (v: unknown): string => encodeURIComponent(JSON.stringify(v))

describe('FP pins: a link nested in the source request is echoed, never issued', () => {
  const cases: Record<string, Ex> = {
    'form field': form(`url=${ENC}`),
    'form field among others': form(`a=1&url=${ENC}&note=100%25`),
    'form field with a trailing link parameter': form(
      `url=${encodeURIComponent(`${SHARED_URL}&x=1`)}`,
    ),
    'query value': { ...SHARE, path: `${R_A1}/share?next=${ENC}`, json: ECHO },
    'double-encoded form field': form(`url=${encodeURIComponent(ENC)}`),
    'triple-encoded form field': form(`url=${encodeURIComponent(encodeURIComponent(ENC))}`),
    'double-encoded query value': {
      ...SHARE,
      path: `${R_A1}/share?next=${encodeURIComponent(ENC)}`,
      json: ECHO,
    },
    'JSON in form': form(`data=${jsonField({ url: SHARED_URL })}`),
    'JSON in form, several members': form(
      `a=1&data=${jsonField({ id: 1, url: SHARED_URL, tags: ['x', 'y'] })}`,
    ),
    'JSON in form, spaces as +': form(
      `data=${jsonField({ note: 'a b', url: SHARED_URL }).replaceAll('%20', '+')}`,
    ),
    'unescaped JSON in form': form(`data=${JSON.stringify({ id: 1, url: SHARED_URL })}`),
    'JSON in JSON in form': form(`data=${jsonField({ inner: JSON.stringify({ url: ENC }) })}`),
    'repeated key in JSON in form': form(
      `data=${encodeURIComponent(`{"url":"a","url":"${SHARED_URL}","url":"b"}`)}`,
    ),
    'encoded link in a JSON body': {
      ...SHARE,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ next: `/open?url=${ENC}` }),
      json: ECHO,
    },
    'referer query value': {
      ...SHARE,
      requestHeaders: { referer: `${ORIGIN}/open?next=${ENC}` },
      json: ECHO,
    },
    'PRG Location forwarding a form field': {
      ...SHARE,
      status: 303,
      requestHeaders: FORM,
      requestBody: `url=${ENC}`,
      responseHeaders: { location: `${R_A1}?sig=${LINK}` },
    },
  }
  for (const [label, src] of Object.entries(cases))
    test(`${label} -> rejects`, () => assertSharedLinkRejects(verdict({ src }), label))
})

describe('TP twins: a link the source request never carried still confirms', () => {
  const OTHER = `${ORIGIN}${R_A1}?sig=another-link-0002`
  const nested: Record<string, string> = {
    'form field': `url=${encodeURIComponent(OTHER)}`,
    'double-encoded form field': `url=${encodeURIComponent(encodeURIComponent(OTHER))}`,
    'JSON in form': `data=${jsonField({ url: OTHER, expiresIn: 3600 })}`,
    'invalid percent escape': 'note=100%&expires=3600',
  }
  for (const [label, requestBody] of Object.entries(nested)) {
    test(`issued JSON signedUrl beside another nested value (${label}) -> confirms`, () => {
      const res = verdict({ src: form(requestBody) })
      assert.equal(res.confirmed, true, res.reason)
    })

    test(`issued PRG 303 Location beside another nested value (${label}) -> confirms`, () => {
      const res = verdict({
        src: {
          ...SHARE,
          status: 303,
          requestHeaders: FORM,
          requestBody,
          responseHeaders: { location: `${R_A1}?sig=${LINK}` },
        },
      })
      assert.equal(res.confirmed, true, res.reason)
    })
  }

  test('an org-a link presented and nested in a referer, replayed on an org-b report -> confirms', () => {
    for (const actor of [ANON, MEMBER_A]) {
      const res = verdict({
        actor,
        src: {
          status: 200,
          path: `${R_A1}?sig=${LINK}`,
          requestHeaders: { referer: `${ORIGIN}/open?next=${ENC}` },
          json: A1,
        },
        target: { path: R_B7, json: B7 },
      })
      assert.equal(res.confirmed, true, res.reason)
    }
  })
})
