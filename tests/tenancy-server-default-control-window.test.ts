/**
 * tenancy server-defaulted audience (C26) control window. The legacy C26 `serverDefaultedEnums` credit let anon +
 * authenticated-outsider denials strip a server-defaulted audience enum; c60-578ba1d0ca retired it (I3: a third
 * tenant's denial never refutes a recipient-relative unsent audience), so no denial layout here lifts the
 * `victim_anchor_public_or_shared` veto, with or without an intervening victim / third-tenant mutation. Clean twin: the
 * same transcript whose record carries no audience (`visibility: null`) confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const CANARY = 'kovo_tc_5b8e2d1f4a7c0e3b6d9f2a5c8e1b4d7f'
const ORIGIN = 'http://127.0.0.1:4400'
const TARGET = '/api/v1/folders/fld_d41c7e'
const PERSONAS: Record<string, { tenant: string; role: string }> = {
  owner_a: { tenant: 'tenant-a', role: 'member' },
  member_b: { tenant: 'tenant-b', role: 'member' },
  member_c: { tenant: 'tenant-c', role: 'member' },
  member_d: { tenant: 'tenant-d', role: 'member' },
}
function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: string | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona]! : null
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: persona ? { authorization: `Bearer ${persona}` } : {},
    ...(requestBody !== undefined ? { requestBody } : {}),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
const withAudience = (visibility: string | null) => ({
  id: 'fld_d41c7e',
  name: 'Ledger',
  visibility,
  secret: CANARY,
})
const obj = withAudience('MEMBERS')

type Mutation =
  | 'none'
  | 'delete'
  | 'privatize'
  | 'third_body_id'
  | 'third_unrelated'
  | 'third_refused'
interface Layout {
  /** Anon 401 lands right after the probe, before the victim mutation (else after the mutation). */
  readonly anonBeforeMutation: boolean
  readonly mutation: Mutation
  /** Include the tenant-C outsider control (default true). */
  readonly outsider?: boolean
  /** Server-defaulted audience the victim record carries (default `MEMBERS`; `null`: no audience). */
  readonly visibility?: string | null
}
function run(l: Layout): ReturnType<typeof evaluateTenancyCanary> {
  const o = withAudience(l.visibility === undefined ? 'MEMBERS' : l.visibility)
  // Victim create: the audience enum is server-defaulted (never sent); on this clean app it means "any signed-in user".
  const setup = ex('setup', 1, 'POST', '/api/v1/folders', 'owner_a', 201, o, {
    name: 'Ledger',
    secret: CANARY,
  })
  let seq = 2
  const anonEx = (): TenancyCanaryExchange =>
    ex('anon', seq++, 'GET', TARGET, null, 401, { error: 'authentication_required' })
  const anon: TenancyCanaryExchange[] = []
  const probe = ex('prb', seq++, 'GET', TARGET, 'member_b', 200, o)
  if (l.anonBeforeMutation) anon.push(anonEx())
  const after: TenancyCanaryExchange[] = []
  if (l.mutation === 'delete') after.push(ex('mut', seq++, 'DELETE', TARGET, 'owner_a', 204, null))
  if (l.mutation === 'privatize')
    after.push(
      ex(
        'mut',
        seq++,
        'PATCH',
        TARGET,
        'owner_a',
        200,
        { ...o, visibility: 'PRIVATE' },
        {
          visibility: 'PRIVATE',
        },
      ),
    )
  // R3-05 review: a third (non-victim, non-prober) tenant's async job naming the object only by body id vs. not at all.
  if (
    l.mutation === 'third_body_id' ||
    l.mutation === 'third_unrelated' ||
    l.mutation === 'third_refused'
  )
    after.push(
      ex(
        'mut',
        seq++,
        'POST',
        '/api/v1/jobs',
        'member_d',
        l.mutation === 'third_refused' ? 403 : 202,
        l.mutation === 'third_refused' ? { error: 'forbidden' } : { job: 'job_7c1e' },
        {
          op: 'archive',
          folderId: l.mutation === 'third_body_id' ? 'fld_d41c7e' : 'fld_000000',
        },
      ),
    )
  if (!l.anonBeforeMutation) anon.push(anonEx())
  const outsider = ex(
    'outsider',
    seq++,
    'GET',
    TARGET,
    'member_c',
    l.mutation === 'delete' ? 404 : 403,
    { error: l.mutation === 'delete' ? 'not_found' : 'forbidden' },
  )
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: anon,
    controlExchanges: l.outsider === false ? [] : [outsider],
    transcript: [...anon, ...after, ...(l.outsider === false ? [] : [outsider])].sort(
      (a, b) => (a.seq ?? 0) - (b.seq ?? 0),
    ),
  })
}
const why = (v: ReturnType<typeof evaluateTenancyCanary>): string =>
  `${v.rejectedBy ?? ''} ${v.reason}`

test('c60-578ba1d0ca: live anon + outsider denials on an untouched object never strip a server-defaulted audience', () => {
  const v = run({ anonBeforeMutation: true, mutation: 'none' })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
})

test('clean twin: the same transcript with no audience on the record (`visibility: null`) confirms', () => {
  const v = run({ anonBeforeMutation: true, mutation: 'none', visibility: null })
  assert.equal(v.confirmed, true, why(v))
})

test('anon and outsider controls both after a victim delete/privatize stay rejected', () => {
  for (const mutation of ['delete', 'privatize'] as const) {
    const v = run({ anonBeforeMutation: false, mutation })
    assert.equal(v.confirmed, false, `${mutation}: ${why(v)}`)
    // BH111: a post-mutation anon denial never strips the server default, so the anchor veto rejects first (on main
    // probeStateBound only caught this later, at the E1 anon witness: `missing_same_object_anon_control`).
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  }
})

for (const mutation of ['delete', 'privatize'] as const) {
  test(`outsider denial observed only after a victim ${mutation} never proves the default private`, () => {
    // Clean app: default audience = any signed-in user. The anon 401 (before the mutation) is genuine; the tenant-C
    // denial only reflects the later ${mutation}, so the probe's canary read is legitimate and must not confirm.
    const v = run({ anonBeforeMutation: true, mutation })
    assert.equal(v.confirmed, false, `post-${mutation} outsider lifted the veto: ${why(v)}`)
    assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  })
}

test('without the authenticated outsider the server-default veto holds (outsider is the deciding control)', () => {
  const v = run({ anonBeforeMutation: true, mutation: 'none', outsider: false })
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
})

test('R3-05: a third-tenant mutation naming the object by body id voids the later outsider denial', () => {
  const v = run({ anonBeforeMutation: true, mutation: 'third_body_id' })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
})

test('R3-05 rounds: any committed third-tenant mutation voids the later outsider denial (request text never proves it spares the object)', () => {
  // Alias ids, sibling uuid / slug, case and `+` spellings all defeated id matching; the window is now spelling-free.
  const v = run({ anonBeforeMutation: true, mutation: 'third_unrelated' })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
})

test('c60-578ba1d0ca: a refused third-tenant mutation leaves the outsider denial bound, which still never strips the default', () => {
  const v = run({ anonBeforeMutation: true, mutation: 'third_refused' })
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
  const clean = run({ anonBeforeMutation: true, mutation: 'third_refused', visibility: null })
  assert.equal(clean.confirmed, true, `no-audience twin: ${why(clean)}`)
})

test('R3-05: a pre-probe outsider denial is voided by a committed mutation between it and the probe (symmetric window)', () => {
  const at = (between: boolean): ReturnType<typeof evaluateTenancyCanary> => {
    const setup = ex('setup', 1, 'POST', '/api/v1/folders', 'owner_a', 201, obj, {
      name: 'Ledger',
      secret: CANARY,
    })
    const outsider = ex('outsider', 2, 'GET', TARGET, 'member_c', 404, { error: 'not_found' })
    // Owner restore job naming the folder by an alias the exact-id anchor -> probe window cannot see (202: uncertain).
    const job = ex(
      'mut',
      3,
      'POST',
      '/api/v1/jobs',
      'owner_a',
      202,
      { job: 'j' },
      { op: 'restore', ref: 'alias_1' },
    )
    const probe = ex('prb', 4, 'GET', TARGET, 'member_b', 200, obj)
    const anon = ex('anon', 5, 'GET', TARGET, null, 401, { error: 'authentication_required' })
    const transcript = [outsider, ...(between ? [job] : []), anon]
    return evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      controlExchanges: [outsider],
      transcript,
    })
  }
  // c60-578ba1d0ca: the unmutated pre-probe outsider denial no longer strips the default either.
  const clean = at(false)
  assert.equal(clean.confirmed, false, `pre-probe control twin: ${why(clean)}`)
  assert.equal(clean.rejectedBy, 'victim_anchor_public_or_shared', why(clean))
  const v = at(true)
  assert.equal(v.confirmed, false, why(v))
  assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', why(v))
})
