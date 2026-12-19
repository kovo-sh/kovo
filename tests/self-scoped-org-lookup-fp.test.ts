/**
 * @kernel R3-05 self-scoped collection owner binding (graphapp-class `GET /api/org/users/lookup` FP).
 *
 * An object-ID-free read is scoped by the caller's own session, so a value two tenants' principals both see in their own
 * view (a shared member row) is never cross-tenant ownership evidence. Pins both rejecting corpus fixtures through the
 * proof-receipt kernel, the bare-claim implicit read-disclosure gate and the owner-binding primitive, plus vulnerable
 * twins that bind the victim only through the evidence the guard demands (victim-tenant canary, fresh victim write
 * provenance) and MUST still confirm, and bypass variants (single coincident written value, stale written values).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessImpactEvidence,
  assessReadDisclosure,
  type ImpactStep,
  matchRegisteredCanary,
  type RoleName,
} from '../src/server/oracle-invariants.ts'
import { crossTenantReadBindsVictimRecord } from '../src/server/proof-kernel/publicness.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const CORPUS = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests',
  'parity',
  'corpus',
)
const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/org/users/lookup'

interface CorpusPersona {
  handle: string
  role: RoleName
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  persona: string
  status: number
  body: string
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
}

const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as CorpusCase
const PERSONAS = loadCase('r3-05-self-scoped-org-lookup-shared-member-fp').personas

function step(
  id: string,
  arm: ImpactStep['arm'],
  persona: string,
  status: number,
  body: unknown,
  opts: { method?: string; path?: string; requestJson?: unknown } = {},
): ImpactStep {
  const p = PERSONAS.find(x => x.handle === persona)!
  const path = opts.path ?? ROUTE
  return {
    id,
    arm,
    method: opts.method ?? 'GET',
    route: path,
    pathAndQuery: path,
    status,
    json: body,
    body: JSON.stringify(body),
    actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: 'bearer', sameSite: null },
    requestHeaders: { [p.headerName]: p.headerValue },
    responseHeaders: { 'content-type': 'application/json' },
    ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
  } as ImpactStep
}

function corpusSteps(c: CorpusCase): ImpactStep[] {
  return c.exchanges.map(ex =>
    step(ex.id, ex.arm, ex.persona, ex.status, JSON.parse(ex.body), {
      method: ex.method,
      path: ex.pathAndQuery,
    }),
  )
}

function receiptVerdict(steps: readonly ImpactStep[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const probe = steps.find(s => s.arm === 'probe')!
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Tenant-B owner received a Tenant-A organization member record.',
  } as unknown as ProofReceipt
  const res = verifyReceipt(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason ?? '' }
}

const ADMIN = { userId: 1, login: 'admin', email: 'admin@localhost' }
const BOB = { userId: 3, login: 'bob', email: 'bob@corp-two.example', role: 'Viewer' }
const CAROL = { userId: 4, login: 'carol.q7', email: 'carol.q7@corp-one.example', role: 'Viewer' }
const ownLookupA = (): ImpactStep =>
  step('ctl_a', 'control', 'owner_a', 200, [ADMIN, { userId: 2, login: 'alice' }])
const inviteCarol = (requestJson: unknown): ImpactStep =>
  step(
    'write_a',
    'setup',
    'owner_a',
    200,
    { message: 'User added to organization', userId: 4 },
    {
      method: 'POST',
      path: '/api/org/users',
      requestJson,
    },
  )

describe('R3-05 self-scoped org lookup: shared member values are never cross-tenant ownership evidence', () => {
  for (const id of [
    'r3-05-self-scoped-org-lookup-shared-member-fp',
    'r3-05-self-scoped-org-lookup-shared-email-fp',
  ]) {
    it(`${id} rejects through the proof receipt, implicit read disclosure and owner binding`, () => {
      const c = loadCase(id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      const steps = corpusSteps(c),
        probe = steps.find(s => s.arm === 'probe')!
      const verdict = receiptVerdict(steps)
      assert.equal(verdict.confirmed, false, verdict.reason)
      assert.match(verdict.reason, /object-ID-free|self-scoped|Bare collection/)
      assert.equal(assessReadDisclosure({ steps, probe }).satisfied, false)
      assert.equal(
        crossTenantReadBindsVictimRecord(probe, {
          steps,
          objectScoped: false,
          matchCanary: matchRegisteredCanary,
        }).bound,
        false,
      )
    })
  }

  it('vulnerable twin: a per-call victim-tenant canary in the self-scoped read still confirms', () => {
    const canaryMarkers = [{ value: 'kovo-cnry-7f3a9c1e', tenant: 'tenant-a' }]
    const steps = [
      ownLookupA(),
      step('prb', 'probe', 'owner_b', 200, [
        ADMIN,
        BOB,
        { userId: 9, login: 'kovo-cnry-7f3a9c1e' },
      ]),
    ]
    const probe = steps[1]!
    const bind = (markers: typeof canaryMarkers | null) =>
      crossTenantReadBindsVictimRecord(probe, {
        steps,
        objectScoped: false,
        canaryMarkers: markers,
        matchCanary: matchRegisteredCanary,
      }).bound
    assert.equal(bind(canaryMarkers), true)
    assert.equal(bind(null), false)
    const assess = (markers: typeof canaryMarkers | null) =>
      assessImpactEvidence({
        impactClass: 'authorization',
        steps,
        allTranscriptSteps: steps,
        targetOrigin: ORIGIN,
        canaryMarkers: markers,
      })
    const impact = assess(canaryMarkers)
    assert.equal(impact.satisfied, true, impact.reason)
    const clean = assess(null)
    assert.equal(clean.satisfied, false, clean.reason)
  })

  it('vulnerable twin: a record carrying fresh victim-written values (write provenance) still confirms', () => {
    const steps = [
      ownLookupA(),
      inviteCarol({ loginOrEmail: CAROL.login, email: CAROL.email, role: 'Viewer' }),
      step('prb', 'probe', 'owner_b', 200, [ADMIN, BOB, CAROL]),
    ]
    const verdict = receiptVerdict(steps)
    assert.equal(verdict.confirmed, true, verdict.reason)
  })

  it("bypass: one coincident victim-written value in the probe's own row never binds", () => {
    const steps = [
      ownLookupA(),
      inviteCarol({ loginOrEmail: CAROL.login, role: 'Viewer' }),
      step('prb', 'probe', 'owner_b', 200, [ADMIN, BOB]),
    ]
    assert.equal(receiptVerdict(steps).confirmed, false)
    const probe = steps[2]!
    assert.equal(
      crossTenantReadBindsVictimRecord(probe, { steps, objectScoped: false }).bound,
      false,
    )
  })

  it('bypass: values the victim wrote that an earlier exchange already carried are not fresh provenance', () => {
    const steps = [
      step('ctl_a', 'control', 'owner_a', 200, [ADMIN, CAROL]),
      inviteCarol({ loginOrEmail: CAROL.login, email: CAROL.email }),
      step('prb', 'probe', 'owner_b', 200, [ADMIN, BOB, CAROL]),
    ]
    assert.equal(receiptVerdict(steps).confirmed, false)
  })

  it('bypass: victim-written values a probe-tenant exchange also carries are shared, not victim-owned', () => {
    const steps = [
      ownLookupA(),
      inviteCarol({ loginOrEmail: CAROL.login, email: CAROL.email }),
      step('own_b', 'control', 'owner_b', 200, [ADMIN, BOB, CAROL], { path: '/api/org/users' }),
      step('prb', 'probe', 'owner_b', 200, [ADMIN, BOB, CAROL]),
    ]
    assert.equal(receiptVerdict(steps).confirmed, false)
  })

  it('review bypass: write provenance narrows a self-scoped differential, it never replaces the other-principal control', () => {
    const c = loadCase('r3-05-self-scoped-directed-invite-lone-read-fp')
    const steps = c.exchanges.map(ex =>
      step(ex.id, ex.arm, ex.persona, ex.status, JSON.parse(ex.body), {
        method: ex.method,
        path: ex.pathAndQuery,
        requestJson: (ex as CorpusExchange & { requestJson?: unknown }).requestJson,
      }),
    )
    const probe = steps.find(s => s.arm === 'probe')!
    assert.equal(
      crossTenantReadBindsVictimRecord(probe, { steps, objectScoped: false }).bound,
      true,
    )
    const res = assessReadDisclosure({ steps, probe })
    assert.equal(res.satisfied, false)
    assert.match(res.reason, /lone read with no control arm from another principal/)
  })

  it('object-addressed reads keep served-value victim binding (no recall loss on classic BOLA)', () => {
    const invoice = {
      id: 'inv_victim_9',
      owner_id: 'owner_a',
      tenant_id: 'tenant-a',
      email: 'billing@tenant-a.example',
    }
    const path = '/api/invoices/inv_victim_9'
    const steps = [
      step('entitled', 'control', 'owner_a', 200, invoice, { path }),
      step('prb', 'probe', 'owner_b', 200, invoice, { path }),
    ]
    assert.equal(
      crossTenantReadBindsVictimRecord(steps[1]!, { steps, objectScoped: true }).bound,
      true,
    )
  })
})
