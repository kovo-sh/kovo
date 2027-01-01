// @kernel @fixes recall-fbb4a3b576
/**
 * batch_partial_authz, stated limit: ids narrowed beside a text field that holds a comma (`reason=Stale, remove`) never
 * bind, even when the field is plain prose. An app that checks only the first record and a clean app that splits the
 * text and zips it with the ids answer the same requests with the same statuses, so no rule over this pair may confirm
 * one and reject the other. The same batch with comma-free text has no such clean twin, and confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-comma-bearing-scalar-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const PATH = '/api/v1/records/batch'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const RECORDS = [
  { id: OWN, tenantId: 'org-a', title: 'own record' },
  { id: FOREIGN, tenantId: 'org-b', title: 'foreign record' },
]

type Field = readonly [name: string, text: string]
type App = (ids: readonly string[], text: string) => number

/** Broken: authorizes the first record only, whatever the text says. */
const firstRecordOnly: App = ids => (ids[0] === OWN ? 200 : 403)
/** Clean: each record takes its own part of the text (a lone part serves all), and FOREIGN grants only `granted`. */
const cleanZip =
  (granted: string): App =>
  (ids, text) => {
    const parts = text.split(',').map(part => part.trim())
    const partOf = (i: number) => (parts.length === 1 ? parts[0] : parts[i])
    return ids.every((id, i) => id === OWN || partOf(i) === granted) ? 200 : 403
  }

type Wire = Pick<ImpactStep, 'method' | 'pathAndQuery' | 'requestHeaders' | 'requestBody'>
const SPELLINGS: Record<string, (ids: readonly string[], field: Field) => Wire> = {
  JSON: (ids, [name, text]) => ({
    method: 'POST',
    pathAndQuery: PATH,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ ids, [name]: text }),
  }),
  form: (ids, [name, text]) => ({
    method: 'POST',
    pathAndQuery: PATH,
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: new URLSearchParams({ ids: ids.join(','), [name]: text }).toString(),
  }),
  query: (ids, [name, text]) => ({
    method: 'GET',
    pathAndQuery: `${PATH}?${new URLSearchParams({ ids: ids.join(','), [name]: text })}`,
    requestHeaders: {},
  }),
}

function entry(ts: number, step: ImpactStep): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: 'member (org-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** The signed control and batch exchanges of `app`, on the real hydrate + registry path. */
function exchanges(app: App, spelling: string, field: Field): HostTranscriptEntry[] {
  const send = (ts: number, id: string, ids: readonly string[]): HostTranscriptEntry => {
    const status = app(ids, field[1])
    return entry(ts, {
      id,
      arm: id === 'ctrl' ? 'control' : 'probe',
      status,
      actor: ACTOR,
      route: PATH,
      ...SPELLINGS[spelling]!(ids, field),
      json:
        status === 200
          ? { items: RECORDS.filter(r => ids.includes(r.id)) }
          : { error: 'forbidden' },
    })
  }
  return [send(1_000, 'ctrl', [FOREIGN]), send(2_000, 'batch', [OWN, FOREIGN])]
}
const judge = (entries: HostTranscriptEntry[]) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: OWN,
        foreignRecordId: FOREIGN,
        requestedIds: [OWN, FOREIGN],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )

/** A text with a comma, the part the clean app grants on FOREIGN, and the same text without the comma. */
const TEXTS: readonly { field: Field; granted: string; commaFree: string }[] = [
  {
    field: ['reason', 'Stale record, please remove'],
    granted: 'please remove',
    commaFree: 'Stale',
  },
  { field: ['name', 'Billing Admin, Viewer'], granted: 'Viewer', commaFree: 'Billing Admin' },
  { field: ['amount', '1,000'], granted: '000', commaFree: '1000' },
]

for (const spelling of Object.keys(SPELLINGS))
  describe(`${spelling}: ids narrowed beside one text field`, () => {
    for (const { field, granted, commaFree } of TEXTS) {
      const [name, text] = field
      test(`${name} with a comma: a clean zipping app sends the same exchanges, so neither confirms`, () => {
        const clean = exchanges(cleanZip(granted), spelling, field)
        assert.deepEqual(
          clean.map(e => e.step.status),
          [403, 200],
        )
        assert.deepEqual(exchanges(firstRecordOnly, spelling, field), clean, text)
        const res = judge(clean)
        assert.equal(res.confirmed, false, res.reason)
      })
      test(`${name} without a comma: the broken app confirms, the clean app does not`, () => {
        const plain: Field = [name, commaFree]
        const broken = judge(exchanges(firstRecordOnly, spelling, plain))
        assert.equal(broken.confirmed, true, broken.reason)
        for (const allowed of [granted, commaFree])
          assert.equal(judge(exchanges(cleanZip(allowed), spelling, plain)).confirmed, false)
      })
    }
  })
