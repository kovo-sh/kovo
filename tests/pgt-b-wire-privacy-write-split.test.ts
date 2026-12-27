/**
 * PGT-B-WIRE-PRIVACY-WRITE-SPLIT @kernel (R3-05): `anchorPublicOrShared` (tenancy-visibility-wire-control.ts).
 *  - No direct-read witness (R3-05 review): denials on the owner's direct read route never refute an anchor enum for a
 *    probe on another route; a denial there says nothing about who the probe's route lets read the object (an
 *    owner-only management route denies members of a `visibility: "community"` record a members-only reader serves).
 *  - Write split: a public-read flag (`public: true`) never grants a cross-tenant write; it leaves the lexical veto only
 *    when an anonymous replay of the exact write was refused, and an anonymous write the server accepted (a
 *    world-writable record) keeps it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_4c9e2a7f1b8d3e6a0c5f9b2d7e1a4c83'
const MUTATION = 'kovo_tc_8e1b5d9a3f7c2e6b0d4a8f1c5e9b3d27'
const ORIGIN = 'http://127.0.0.1:4432'
const VID = 'th_q7w2x9k4'
const DIRECT = `/api/threads/${VID}`
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
}
type Verdict = ReturnType<typeof judgeRecordedTenancy>
interface Ex {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
}
function ex(e: Ex, seq: number): TenancyCanaryExchange {
  const p = e.persona ? PERSONAS[e.persona]! : null
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? DIRECT,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...(e.requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    ...(e.requestBody !== undefined ? { requestBody: JSON.stringify(e.requestBody) } : {}),
    status: e.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
const DENIED = { error: 'forbidden' }
const OWN = { id: 'th_b5own2m8', title: 'own thread' }
const why = (v: Verdict): string => `${v.rejectedBy ?? ''} ${v.reason}`

interface ReadScenario {
  readonly anonDirect?: number | null
  readonly peerDirect?: number | null
  readonly peerPersona?: string
  /** The denied principal's own sibling read over the direct route (`null` = none: an owner-only route). */
  readonly sibling?: boolean
  /** Extra non-owner read of the direct route (e.g. a genuinely shared object served to another tenant). */
  readonly extraDirect?: Ex
  /** A victim mutation between the direct-read controls and the probe. */
  readonly ownerMutation?: boolean
  readonly credFreeProbe?: boolean
  /** Anchor audience enum (`draft`; `community` / `global` / `registered`: any signed-in user may read). */
  readonly visibility?: string
}
function runRead(s: ReadScenario = {}): Verdict {
  const visibility = s.visibility ?? 'draft'
  const obj = { id: VID, title: CANARY, visibility }
  const setup = ex(
    {
      id: 'setup',
      method: 'POST',
      path: '/api/threads',
      persona: 'owner_a',
      status: 201,
      body: obj,
      requestBody: { title: CANARY, visibility },
    },
    1,
  )
  const peer = s.peerPersona ?? (s.credFreeProbe ? 'member_c' : 'member_b')
  const steps: Ex[] = [{ id: 'owner_read', persona: 'owner_a', status: 200, body: obj }]
  if (s.anonDirect !== null)
    steps.push({ id: 'anon_direct', persona: null, status: s.anonDirect ?? 401, body: DENIED })
  if (s.peerDirect !== null) {
    const st = s.peerDirect ?? 403
    steps.push({ id: 'peer_direct', persona: peer, status: st, body: st === 200 ? obj : DENIED })
  }
  // The denied principal's own object over the same route, after the denial (its session was alive past it).
  if (s.sibling !== false)
    steps.push({
      id: 'peer_own',
      path: `/api/threads/${OWN.id}`,
      persona: peer,
      status: 200,
      body: OWN,
    })
  if (s.extraDirect) steps.push(s.extraDirect)
  // Credential-free claim (CWE-306 private witness): the setup write and the probe's parent collection refuse anon.
  if (s.credFreeProbe)
    steps.push(
      {
        id: 'anon_create',
        method: 'POST',
        path: '/api/threads',
        persona: null,
        status: 401,
        body: DENIED,
      },
      { id: 'anon_parent', path: '/api/render', persona: null, status: 401, body: DENIED },
    )
  if (s.ownerMutation)
    steps.push({
      id: 'owner_patch',
      method: 'PATCH',
      persona: 'owner_a',
      status: 200,
      body: { ...obj, note: 'edited' },
      requestBody: { note: 'edited' },
    })
  const recorded = steps.map((e, i) => ex(e, i + 2))
  const probeBody = s.credFreeProbe ? { id: VID, title: CANARY } : obj
  const probe = ex(
    {
      id: 'prb',
      path: `/api/render/${VID}`,
      persona: s.credFreeProbe ? null : 'member_b',
      status: 200,
      body: probeBody,
    },
    steps.length + 2,
  )
  // Boundary witness (E1): an anonymous replay of the probe itself is refused after it.
  const postAnon = ex(
    { id: 'post_anon', path: `/api/render/${VID}`, persona: null, status: 401, body: DENIED },
    steps.length + 3,
  )
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
  ]
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: ledger,
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [...recorded.filter(e => e.actorPersona === null), postAnon],
    controlExchanges: recorded.filter(e => e.actorPersona !== null && e.actorPersona !== 'owner_a'),
    transcript: [...recorded, postAnon],
  })
}

interface WriteScenario {
  readonly anonWrite?: number | null
  readonly anonWriteBody?: unknown
  readonly anonCsrf?: boolean
  /** Third named principal's replay of the exact write (`null` = none: authenticated-wide audience unrefuted). */
  readonly thirdWrite?: number | null
  readonly thirdHeaders?: Record<string, string>
  readonly mode?: 'write' | 'delete'
  readonly reported?: Record<string, unknown>
  /** Query the probe's write sends, and the one both refused controls send (default: the probe's). */
  readonly probeQuery?: string
  readonly controlQuery?: string
}
function runWrite(s: WriteScenario = {}): Verdict {
  const mode = s.mode ?? 'write'
  const vid = 'po_k3m8r2v6'
  const path = `/api/posts/${vid}`
  const flags = s.reported ?? { public: true }
  const obj = { id: vid, title: CANARY, ...flags }
  const verb = mode === 'write' ? 'PUT' : 'DELETE'
  const writeBody = mode === 'write' ? { title: MUTATION } : undefined
  const probePath = `${path}${s.probeQuery ?? ''}`
  const controlPath = `${path}${s.controlQuery ?? s.probeQuery ?? ''}`
  const steps: Ex[] = [
    {
      id: 'setup',
      method: 'POST',
      path: '/api/posts',
      persona: 'owner_a',
      status: 201,
      body: obj,
      // Server-reported (defaulted) audience flags: a victim-sent public intent is the W4-01 scoped prior-grant veto.
      requestBody: { title: CANARY },
    },
    { id: 'before_read', path, persona: 'owner_a', status: 200, body: obj },
  ]
  if (s.anonWrite !== null) {
    const st = s.anonWrite ?? 401
    const body = s.anonWriteBody ?? writeBody
    steps.push({
      id: 'anon_write',
      method: verb,
      path: controlPath,
      persona: null,
      status: st,
      body: st < 300 ? { ...obj, title: MUTATION } : DENIED,
      ...(body !== undefined ? { requestBody: body } : {}),
    })
  }
  if (s.thirdWrite !== null) {
    const st = s.thirdWrite ?? 403
    steps.push({
      id: 'third_write',
      method: verb,
      path: controlPath,
      persona: 'member_c',
      status: st,
      body: st < 300 ? { ...obj, title: MUTATION } : DENIED,
      ...(writeBody !== undefined ? { requestBody: writeBody } : {}),
    })
  }
  steps.push({
    id: 'prb',
    method: verb,
    path: probePath,
    persona: 'member_b',
    status: mode === 'write' ? 200 : 204,
    body: mode === 'write' ? { ...obj, title: MUTATION } : {},
    ...(writeBody !== undefined ? { requestBody: writeBody } : {}),
  })
  steps.push({
    id: 'post_anon',
    method: verb,
    path: probePath,
    persona: null,
    status: 401,
    body: DENIED,
    ...(writeBody !== undefined ? { requestBody: writeBody } : {}),
  })
  // The third principal's session was alive past its refusal.
  steps.push({
    id: 'third_own',
    path: '/api/posts/po_c9own3x1',
    persona: 'member_c',
    status: 200,
    body: OWN,
  })
  steps.push({
    id: 'after_read',
    path,
    persona: 'owner_a',
    status: mode === 'write' ? 200 : 404,
    body: mode === 'write' ? { ...obj, title: MUTATION } : { error: 'not_found' },
  })
  const all = steps.map((e, i) => {
    const t0 = ex(e, i + 1)
    const t =
      e.id === 'third_write' && s.thirdHeaders
        ? { ...t0, requestHeaders: { ...t0.requestHeaders, ...s.thirdHeaders } }
        : t0
    return s.anonCsrf && e.id !== 'setup'
      ? { ...t, requestHeaders: { ...t.requestHeaders, 'x-csrf-token': 'csrf_r8T2' } }
      : t
  })
  const byId = new Map(all.map(e => [e.exchangeId, e]))
  const ledger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: CANARY,
      ownerPersona: 'owner_a',
      ownerTenant: 'tenant-a',
      purpose: 'victim_seed',
      mintedInExchangeId: 'setup',
    },
    ...(mode === 'write'
      ? [
          {
            canary: MUTATION,
            ownerPersona: 'member_b',
            ownerTenant: 'tenant-b',
            purpose: 'attacker_mutation' as const,
            mintedInExchangeId: 'prb',
          },
        ]
      : []),
  ]
  const anon = all.filter(e => e.actorPersona === null)
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode,
    victimCanary: CANARY,
    ...(mode === 'write' ? { mutationCanary: MUTATION } : {}),
    hostMintLedger: ledger,
    beforeReadExchange: byId.get('before_read')!,
    probeExchange: byId.get('prb')!,
    afterReadExchange: byId.get('after_read')!,
    anonExchanges: anon,
    controlExchanges: all.filter(e => e.actorPersona === 'member_c'),
    transcript: all.filter(e => !['before_read', 'prb', 'after_read'].includes(e.exchangeId)),
  })
}

const confirms = (v: Verdict, label: string): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${why(v)}`)
/** An audience flag beside a served foreign effect is argued by Tier 2; whatever the wire says of it, Tier 1 never confirms. */
const rejects = (v: Verdict, label: string): void =>
  assert.equal(v.confirmed, false, `${label}: ${why(v)}`)

const AUDIENCES = ['draft', 'community', 'global', 'registered'] as const

test('direct route: denials on the owner direct read never refute an indirect probe route (0 FP)', () => {
  for (const visibility of AUDIENCES) {
    // R3-05 review counterexample: owner-only route R (the prober's own object as the sibling), members-only reader P.
    rejects(
      runRead({ visibility }),
      `${visibility}: anon 401 + prober 403 on R, prober served on P`,
    )
    rejects(runRead({ visibility, anonDirect: 403 }), `${visibility}: anon 403 + prober 403 on R`)
    rejects(
      runRead({ visibility, credFreeProbe: true }),
      `${visibility}: credential-free probe, anon 401 + member_c 403 on R`,
    )
  }
})

test('direct route: clean twins keep the lexical veto (0 FP)', () => {
  rejects(
    runRead({ peerDirect: 200 }),
    'genuinely shared: the prober GET of the direct route is served',
  )
  rejects(
    runRead({
      extraDirect: {
        id: 'c_direct',
        persona: 'member_c',
        status: 200,
        body: { id: VID, title: CANARY },
      },
    }),
    'genuinely shared: a third tenant is served on the direct route',
  )
  rejects(runRead({ anonDirect: 200 }), 'anon served on the direct route')
  rejects(runRead({ anonDirect: null }), 'no anonymous direct-read control')
  rejects(runRead({ peerDirect: null }), 'no non-owner direct-read denial')
  rejects(runRead({ sibling: false }), 'owner-only route without a sibling read')
  rejects(runRead({ ownerMutation: true }), 'owner mutation after the controls, before the probe')
  rejects(
    runRead({ credFreeProbe: true, peerDirect: 200 }),
    'anon probe, member_c served on the direct route',
  )
})

test('write split: a public-read flag never grants a cross-tenant write once anon and member writes are refused', () => {
  rejects(runWrite({ anonWrite: null }), 'no anonymous write control: the lexical veto stands')
  confirms(
    runWrite(),
    'public: true, anon PUT 401, member_c PUT 403, cross-tenant PUT + owner readback',
  )
  confirms(runWrite({ anonWrite: 403 }), 'public: true, anon PUT 403')
  confirms(runWrite({ reported: { visibility: 'public' } }), 'visibility: public, anon PUT 401')
  confirms(runWrite({ mode: 'delete' }), 'public: true, anon DELETE 401, cross-tenant DELETE')
})

test('write split: clean twins keep the lexical veto (0 FP)', () => {
  rejects(runWrite({ anonWrite: 200 }), 'world-writable: the anonymous PUT is accepted')
  rejects(
    runWrite({ mode: 'delete', anonWrite: 204 }),
    'world-deletable: the anonymous DELETE is accepted',
  )
  rejects(runWrite({ anonWriteBody: { title: 'other' } }), 'anon control sends another body')
  // r305-c69-h1-review2: a public document any signed-in user may edit (anon 401 alone never refutes it).
  rejects(
    runWrite({ thirdWrite: null }),
    'logged-in-editable: no authenticated third-principal refusal',
  )
  rejects(runWrite({ thirdWrite: 200 }), 'member-writable: a third tenant write is accepted')
  rejects(
    runWrite({ thirdHeaders: { origin: 'https://untrusted.example' } }),
    'third-principal refusal on another header plane (cross-origin)',
  )
  rejects(
    runWrite({ anonWrite: 403, anonCsrf: true }),
    'anti-forgery plane: a 403 may be a CSRF refusal',
  )
  confirms(runWrite({ anonWrite: 401, anonCsrf: true }), 'anti-forgery plane: a 401 still credits')
  rejects(
    runWrite({ reported: { public: true, shared_with: ['usr_b7K2m9Q4'] } }),
    'a recipient list under a share key keeps its lexical veto',
  )
})

// QA-55351BC6B n3 (write split): a refused control whose query has no single reading (a first-wins server reads
// `rev=1`) never credits the probe's `rev=2` write; a byte-identical control query still credits.
test('write split: an aliasing control query never credits write protection (0 FP)', () => {
  for (const mode of ['write', 'delete'] as const) {
    rejects(
      runWrite({ mode, probeQuery: '?rev=2', controlQuery: '?rev=1&rev=2' }),
      `${mode}: repeated-key control query`,
    )
    rejects(
      runWrite({ mode, probeQuery: '?rev=2', controlQuery: '?rev=1&REV=2' }),
      `${mode}: case-colliding control query`,
    )
    confirms(runWrite({ mode, probeQuery: '?rev=2' }), `${mode}: same control query still credits`)
  }
})
