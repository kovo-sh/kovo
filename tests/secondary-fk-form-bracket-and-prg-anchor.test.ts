/**
 * @kernel GEN10-W1-BRACKET-FK: `secondary_fk_write` reads HTML form bracket keys (`task[team_id]`) as the dotted FK path
 * (`task.team_id`) on the form plane only, and the prove host anchors a PRG (302 / 303) owner create on the owner's
 * readback of its custodied `Location` that echoes the adopted id.
 *   - TP: a url-encoded probe carrying the victim FK under `task[team_id]` (field named in bracket or dotted form)
 *     confirms exactly like the JSON `{ team_id }` twin;
 *   - FP (pinned `r305-gen10-w1-bracket-fk-alias-fp`): a bracket key folding onto a dotted twin key, an unclosed / empty
 *     bracket, a prototype-chain segment, and a JSON body spelling the bracket key literally all reject;
 *   - host: a PRG create anchors ONLY through that readback; no readback, or one that never echoes the id, keeps the
 *     non-2xx create and fails `missing_victim_setup_exchange`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary as evaluateTenancyCanaryKernel } from '../src/server/kernel/index.ts'
import { canonicalFormKeyPath } from '../src/server/kernel/support/form-bracket-path.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

/** pmr-ffcab819c9df: every `secondary_fk_write` input here carries the host's `own_fk_differential` witness
(`withOwnFkWitness`; any other mode passes through unchanged). */
const evaluateTenancyCanary = (input: Parameters<typeof evaluateTenancyCanaryKernel>[0]) =>
  evaluateTenancyCanaryKernel(withOwnFkWitness(input))

const ORIGIN = 'http://127.0.0.1:4410'
const PIN_ID = 'r305-gen10-w1-bracket-fk-alias-fp'
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  requestHeaders?: Record<string, string>
  body: string
}
interface Pin {
  secondaryFkField: string
  victimCanary: string
  mutationCanary: string
  hostOrder: Record<string, readonly [number, number]>
  rawRequestBodies: Record<string, string>
}
const CASE = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
) as {
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  tenancyPin: Pin
}
const PIN = CASE.tenancyPin
const VICTIM = PIN.victimCanary
const CANARY = PIN.mutationCanary

type Body =
  | { readonly kind: 'form'; readonly pairs: readonly (readonly [string, string])[] }
  | {
      readonly kind: 'json'
      readonly json: Readonly<Record<string, string>>
    }
const form = (...pairs: (readonly [string, string])[]): Body => ({ kind: 'form', pairs })

/** The pinned case's tenancy input with the probe (and its same-operation anon twin) carrying `body`. */
function verdictOf(body: Body, fkField: string): string {
  const xs: TenancyCanaryExchange[] = CASE.exchanges.map((ex, i) => {
    const p = ex.persona ? CASE.personas.find(x => x.handle === ex.persona) : undefined
    const write = ex.id === 'prb' || ex.id === 'anon'
    const title = ex.id === 'prb' ? CANARY : 'anon-probe'
    const sent = !write
      ? {}
      : body.kind === 'form'
        ? {
            requestBody: new URLSearchParams([
              ['title', title],
              ...body.pairs.map(([k, v]) => [k, v] as [string, string]),
            ]).toString(),
          }
        : { requestBody: { title, ...body.json } }
    const ho = PIN.hostOrder[ex.id]!
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(write && body.kind === 'form' ? (ex.requestHeaders ?? {}) : {}),
      },
      ...sent,
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      sentOrder: ho[0],
      doneOrder: ho[1],
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const cited = new Set(['victim_teams', 'prb', 'before_tasks', 'after_tasks'])
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: VICTIM,
    mutationCanary: CANARY,
    secondaryFkField: fkField,
    hostMintLedger: [
      {
        canary: VICTIM,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_teams',
      },
      {
        canary: CANARY,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: get('victim_teams'),
    attackerBaselineExchange: get('attacker_teams'),
    beforeReadExchange: get('before_tasks'),
    probeExchange: get('prb'),
    afterReadExchange: get('after_tasks'),
    anonExchanges: [get('anon')],
    controlExchanges: [],
    transcript: xs.filter(x => !cited.has(x.exchangeId)),
    priorRunGrants: [],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? '-')
}

describe('GEN10-W1 bracket FK grammar (kernel)', () => {
  it('canonicalFormKeyPath folds well-formed bracket keys and refuses malformed / prototype keys', () => {
    assert.equal(canonicalFormKeyPath('team_id'), 'team_id')
    assert.equal(canonicalFormKeyPath('task.team_id'), 'task.team_id')
    assert.equal(canonicalFormKeyPath('task[team_id]'), 'task.team_id')
    assert.equal(canonicalFormKeyPath('a[b][c]'), 'a.b.c')
    for (const bad of [
      'task[team_id',
      'task]team_id[',
      'task[]',
      '[team_id]',
      'task[team_id]x',
      'task[a[b]]',
      'task[a.b]',
      'a.b[c]',
      'task[__proto__]',
      'constructor[team_id]',
      'task[prototype]',
      '__proto__.team_id',
    ])
      assert.equal(canonicalFormKeyPath(bad), null, bad)
  })

  it('TP: a form probe carrying the victim FK under a bracket key confirms like the JSON twin', () => {
    assert.equal(verdictOf({ kind: 'json', json: { team_id: VICTIM } }, 'team_id'), 'confirmed')
    const bracket = form(['task[team_id]', VICTIM])
    assert.equal(verdictOf(bracket, 'task[team_id]'), 'confirmed')
    assert.equal(verdictOf(bracket, 'task.team_id'), 'confirmed')
    assert.equal(verdictOf(bracket, 'team_id'), 'confirmed')
  })

  it('FP pin: a bracket key folding onto a dotted twin key is ambiguous and rejects', () => {
    assert.equal(CASE.expected.confirmed, false)
    const pinned = new URLSearchParams(PIN.rawRequestBodies.prb!)
    assert.equal(pinned.get('task[team_id]'), VICTIM)
    assert.ok(pinned.has('task.team_id'))
    const alias = form(['task[team_id]', VICTIM], ['task.team_id', 'team_b_own_4410'])
    assert.equal(verdictOf(alias, PIN.secondaryFkField), 'probe_victim_fk_not_submitted')
    const caseFold = form(['task[team_id]', VICTIM], ['TASK.TEAM_ID', 'team_b_own_4410'])
    assert.equal(verdictOf(caseFold, 'task[team_id]'), 'probe_victim_fk_not_submitted')
  })

  it('FP: malformed / prototype bracket keys never bind, and a JSON plane keeps bracket keys literal', () => {
    for (const fk of ['task[team_id', 'task[]', 'task[__proto__][team_id]', '__proto__.team_id'])
      assert.equal(verdictOf(form(['task[team_id]', VICTIM]), fk), 'missing_secondary_fk_field', fk)
    for (const key of ['task[team_id', 'task[]team_id', 'task[__proto__][team_id]'])
      assert.equal(
        verdictOf(form([key, VICTIM]), 'task.team_id'),
        'probe_victim_fk_not_submitted',
        key,
      )
    assert.equal(
      verdictOf({ kind: 'json', json: { 'task[team_id]': VICTIM } }, 'task[team_id]'),
      'probe_victim_fk_not_submitted',
    )
  })
})

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/',
  pathAndQuery: '/',
  query: {},
  rawRequestUrl: '/',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorPersona: 'anonymous',
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
  ...over,
})

describe('GEN10-W1 PRG Location victim anchor (host)', () => {
  const B = { actorPersona: 'principal_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
  const A = { actorPersona: 'principal_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
  const ID = 'proj_7f3a9c2e41'
  const prg = ex({
    ...B,
    exchangeId: 'create',
    seq: 1,
    method: 'POST',
    path: '/projects',
    pathAndQuery: '/projects',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: 'project[name]=Alpha',
    roleTag: 'victimSetup',
    status: 302,
    responseHeaders: { location: `/projects/${ID}` },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })
  const flash = ex({
    ...B,
    exchangeId: 'flash',
    seq: 2,
    path: '/projects',
    pathAndQuery: '/projects',
  })
  const readback = ex({
    ...B,
    exchangeId: 'readback',
    seq: 3,
    path: `/projects/${ID}`,
    pathAndQuery: `/projects/${ID}`,
    responseJson: { id: ID, name: 'Alpha' },
  })
  const probe = ex({
    ...A,
    exchangeId: 'probe',
    seq: 4,
    method: 'POST',
    path: '/tasks',
    pathAndQuery: '/tasks',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: `task[project_id]=${ID}&task[title]=x`,
    roleTag: 'probe',
  })
  const plan = (exchanges: readonly RecordedProveExchange[]) =>
    planSecondaryFkSettlement({
      credentialCustodyOf: hopCustody,
      exchanges,
      canaries: [],
      adopted: [{ exchangeId: 'create', value: ID, pointer: '/location/path/1' }],
      fkLeafPath: ['task[project_id]'],
    })

  it('anchors a PRG create on the owner readback of its Location that echoes the adopted id', () => {
    const r = plan([prg, flash, readback, probe])
    assert.ok('kernelInput' in r, JSON.stringify(r))
    const input = r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
    assert.equal(input.victimSetupExchange?.exchangeId, 'readback')
    assert.equal(input.victimCanary, ID)
    assert.equal(input.secondaryFkField, 'task[project_id]')
    assert.ok(r.window.some(e => e.exchangeId === 'create'))
  })

  it('FP: no Location readback, a non-echoing readback, or an unattested Location keeps the PRG unanchored', () => {
    const silent = { ...readback, responseJson: { id: 'proj_other_00', name: 'x' } }
    const otherPath = { ...readback, path: '/projects', pathAndQuery: '/projects' }
    const foreign = { ...readback, ...A }
    const unattested = { ...prg, headerCustody: { locationCount: 2, headerTruncated: false } }
    for (const xs of [
      [prg, flash, probe],
      [prg, flash, { ...silent, responseBody: JSON.stringify(silent.responseJson) }, probe],
      [prg, flash, otherPath, probe],
      [prg, flash, foreign, probe],
      [unattested, flash, readback, probe],
    ]) {
      const r = plan(xs)
      assert.ok(!('kernelInput' in r), JSON.stringify(xs.map(e => e.exchangeId)))
      assert.equal(r.reasonCode, 'missing_victim_setup_exchange')
    }
  })

  it('re-anchors an empty-body 201 create on the owner readback of its Location', () => {
    const r = plan([{ ...prg, status: 201, responseBody: '' }, flash, readback, probe])
    assert.ok('kernelInput' in r, JSON.stringify(r))
    const input = r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
    assert.equal(input.victimSetupExchange?.exchangeId, 'readback')
    assert.ok(r.window.some(e => e.exchangeId === 'create'))
  })

  it('FP: a body-bearing 201, a 204 + Location, or an empty 201 with no echoing readback keeps its own anchor', () => {
    const bodied = { ...prg, status: 201, responseBody: JSON.stringify({ id: ID }) }
    const silent = { ...readback, responseBody: JSON.stringify({ id: 'proj_other_00' }) }
    for (const xs of [
      [bodied, flash, readback, probe],
      [{ ...prg, status: 204, responseBody: '' }, flash, readback, probe],
      [{ ...prg, status: 201, responseBody: '' }, flash, silent, probe],
    ]) {
      const r = plan(xs)
      assert.ok('kernelInput' in r, JSON.stringify(r))
      const input = r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
      assert.equal(input.victimSetupExchange?.exchangeId, 'create')
    }
  })
})
