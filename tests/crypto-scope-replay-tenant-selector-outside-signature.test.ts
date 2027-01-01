// @kernel
/**
 * `cryptographic_scope_replay` on an app whose export link signs only the path and expiry, while a request header picks
 * the tenant. The link an org-a member was issued then opens org-b's export on the very same signed path. The issuance
 * body names no tenant, so the own-resource rule must not read that silence as "the source served the replayed tenant".
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'tenant-selector-outside-signature-key-0123456789'
const LINK = '/exports/download?expires=1893456000&sig='
const VALID = `${LINK}valid-link-0001`
const EXPORT_A = { id: 'exp-a1', tenantId: 'org-a', title: 'Org A ledger', totalCents: 120_000 }
const EXPORT_B = { id: 'exp-b7', tenantId: 'org-b', title: 'Org B payroll', totalCents: 9_850_000 }

type Actor = ImpactStep['actor']
const MEMBER_A: Actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
}
const MEMBER_B: Actor = { ...MEMBER_A, handle: 'member_b', tenant: 'org-b' }

interface Exchange {
  method: string
  path: string
  /** The `x-tenant-id` selector the request sent. */
  tenant: string
  status: number
  json: unknown
  actor?: Actor
  /** The host's role label for the actor, naming every tenant it belongs to. */
  roleLabel?: string
}
function entry(id: string, ts: number, x: Exchange): HostTranscriptEntry {
  const actor = x.actor ?? MEMBER_A
  const step: ImpactStep = {
    id,
    arm: id === 'tamper-ctl' ? 'control' : 'probe',
    method: x.method,
    status: x.status,
    actor,
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    requestHeaders: { authorization: `Bearer session-${actor.handle}`, 'x-tenant-id': x.tenant },
    json: x.json,
    body: JSON.stringify(x.json),
  }
  const base = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: actor.handle,
    cleanSession: true,
    origin: 'https://api.example.test',
    ...(x.roleLabel === undefined ? {} : { actorRoleLabel: x.roleLabel }),
  } as HostTranscriptEntry
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** member_a gets a link while working in org-a, then opens it (tampered, then valid) with the `tenant` selector. */
function verdict(
  replay: { tenant: string; status: number; json: unknown; roleLabel?: string },
  source: Partial<Exchange> = {},
) {
  const { tenant } = replay
  const create = { method: 'POST', path: '/exports', status: 201 }
  const entries = [
    entry('seed-b', 1, { ...create, tenant: 'org-b', actor: MEMBER_B, json: EXPORT_B }),
    entry('issue', 2, { ...create, tenant: 'org-a', json: { signedUrl: VALID }, ...source }),
    entry('tamper-ctl', 3, {
      method: 'GET',
      path: `${LINK}tampered-link`,
      tenant,
      status: 403,
      json: { error: 'invalid_signature' },
    }),
    entry('replay', 4, { method: 'GET', path: VALID, ...replay }),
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

describe('export link whose signature does not cover the tenant selector', () => {
  test('TP twin: a link issued in org-a opens the org-b export -> confirms', () => {
    const res = verdict({ tenant: 'org-b', status: 200, json: EXPORT_B })
    assert.equal(res.confirmed, true, res.reason)
  })

  test('clean twin: the app binds the link to org-a and refuses the org-b selector -> rejects', () => {
    const res = verdict({ tenant: 'org-b', status: 403, json: { error: 'invalid_signature' } })
    assert.equal(res.confirmed, false, res.reason)
  })

  test('clean twin: the app ignores the org-b selector and serves the org-a export -> rejects', () => {
    const res = verdict({ tenant: 'org-b', status: 200, json: EXPORT_A })
    assert.equal(res.confirmed, false, res.reason)
  })

  test('clean twin: the link opens the org-a export it was issued for -> rejects', () => {
    const res = verdict({ tenant: 'org-a', status: 200, json: EXPORT_A })
    assert.equal(res.confirmed, false, res.reason)
  })

  // Only the unchanged selector tells this from the TP twin: a fix must not reopen the shared-object false positive.
  test('clean twin: a guest link to one org-b export shared with org-a, same selector -> rejects', () => {
    const res = verdict({ tenant: 'org-a', status: 200, json: EXPORT_B })
    assert.equal(res.confirmed, false, res.reason)
  })

  test('clean twin: the holder belongs to both tenants and switches to org-b -> rejects', () => {
    const roleLabel = 'member (org-a); member (org-b)'
    const res = verdict({ tenant: 'org-b', status: 200, json: EXPORT_B, roleLabel })
    assert.equal(res.confirmed, false, res.reason)
  })

  test('clean twin: a guest only opened a shared link it was handed, then again under org-b -> rejects', () => {
    const opened = { method: 'GET', path: VALID, status: 200, json: { title: EXPORT_B.title } }
    const res = verdict({ tenant: 'org-b', status: 200, json: EXPORT_B }, opened)
    assert.equal(res.confirmed, false, res.reason)
  })
})
