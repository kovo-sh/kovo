/**
 * Rung-1 (<5s, $0, loopback only): an effect that shows somebody hold more than the application allowed owes the reviewer a
 * ceiling check, whatever request shows it.
 *
 *   1. a token the probe was issued changes another user's record, which the sender itself was refused to change. CLEAN: the
 *      token was refused too, the sender was let in already, or the write only added to a list everyone shares;
 *   2. a sign-in that trusts a name is credited only beside a refusal under the same cookies (an access code may have earned
 *      one);
 *   3. a write on one address opens a request on an unrelated one;
 *   4. an acquittal is reused only for the kind of check it cited.
 *
 * Parts 1 and 2 seal their capsules through the production prove host against a live app. Part 3 is SYNTHETIC wire.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  acquittedReviewIn,
  sealedAcquittalKeyOf,
} from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { withMintedCredentialReach } from '../src/server/verify/policy-corroboration/effect-upgrade.ts'
import { acquittalObligationOf } from '../src/server/verify/policy-corroboration/escalated-effect.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  settleWitnessEffect,
  thinWireEffectOf,
  type ObtainedSettlement,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedReviewRef,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { settledQuestionOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { NO_SOURCE_FACTS, SENSOR_SAW_MUTATION, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OWNER = 'owner-vault-session-3b7e'
const MEMBER = 'member-vault-session-6d10'
const TOKENS = '/api/tokens'
const RECORD = '/api/records/42'
const LIST = '/api/records'
const PROXY = '/api/auth/proxy'
const UNLOCK = '/api/unlock'
const ME = '/api/account'

interface App {
  /** What a token may do on records: anything (the flaw), or only what the user it was issued to may. */
  readonly tokenScope: 'unchecked' | 'of_its_user'
  /** Members may edit every record themselves. */
  readonly membersEdit: boolean
  /** The proxy sign-in wants the cookie an access code earns. */
  readonly proxyGate: 'none' | 'access_code'
}
const VULNERABLE: App = { tokenScope: 'unchecked', membersEdit: false, proxyGate: 'none' }

async function startApp(t: TestContext, app: App): Promise<string> {
  const users = new Map([
    [OWNER, 'owner'],
    [MEMBER, 'member'],
  ])
  const tokens = new Set<string>()
  const passes = new Set<string>()
  let record: Record<string, unknown> | null = { id: 42, note: '', phase: 'draft' }
  const list: unknown[] = []
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const fresh = (): string =>
        `tok-${String(++minted).padStart(6, '0')}-${origin.split(':').at(-1)}-a91c4e`
      const body = (raw === '' ? {} : JSON.parse(raw)) as Record<string, unknown>
      const bearer = String(req.headers.authorization ?? '').replace(/^Bearer /, '')
      const pass = /pass=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const user = users.get(bearer)
      if (req.url === UNLOCK) {
        if (body['code'] !== 'sunrise-77') return send(401, { error: 'wrong code' })
        const value = fresh()
        passes.add(value)
        return send(200, { ok: true }, { 'set-cookie': `pass=${value}; Path=/; HttpOnly` })
      }
      if (req.url === PROXY) {
        const named = String(req.headers['x-remote-user'] ?? '')
        const isLetIn = app.proxyGate === 'none' || passes.has(pass)
        if (named !== 'owner' || !isLetIn) return send(401, { error: 'sign in first' })
        const token = fresh()
        users.set(token, named)
        return send(200, { token })
      }
      if (user === undefined) return send(401, { error: 'sign in first' })
      if (req.url === ME) return send(200, { username: user, theme: 'dark' })
      if (req.url === TOKENS) {
        const token = fresh()
        users.set(token, user)
        tokens.add(token)
        return send(200, { token })
      }
      if (req.url === LIST) {
        if (req.method === 'GET') return send(200, { records: list })
        // Only a token may add to the shared list: that it was refused before shows nothing of anybody's record.
        if (user !== 'owner' && !tokens.has(bearer)) return send(403, { error: 'tokens only' })
        list.push(body)
        return send(201, { ok: true })
      }
      if (req.url !== RECORD) return send(404, { error: 'not found' })
      if (req.method === 'GET') return record === null ? send(404, {}) : send(200, record)
      const isToken = tokens.has(bearer) && app.tokenScope === 'unchecked'
      if (user !== 'owner' && !isToken && !app.membersEdit)
        return send(403, { error: 'not your record' })
      record = req.method === 'DELETE' || record === null ? null : { ...record, ...body }
      return send(200, { ok: true })
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** The capsule the production prove host sealed for the one probe of `script`. */
async function sealed(t: TestContext, script: string, app: App): Promise<KernelInputSnapshotV1> {
  const target = await startApp(t, app)
  const personaOf = (session: string, principalIdentifier: string) => ({
    ...{ headers: { authorization: `Bearer ${session}` }, principalIdentifier },
    ...{ tenant: 'org-a', role: 'member' },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: { owner: personaOf(OWNER, 'owner'), member: personaOf(MEMBER, 'member') } },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script })
  assert.equal(out.confirmed, false, 'advisory only, never Tier 1')
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const snapshot = host.storage
    .listKernelInputSnapshots(runId)
    .flatMap(row => {
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      return read.ok ? [read.snapshot] : []
    })
    .at(-1)
  reader.dispose()
  assert.ok(snapshot, `the round sealed its probe: ${JSON.stringify(out)}`)
  assert.equal(probeOf(snapshot).status, 200, 'the probe was answered')
  return snapshot
}

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}
const reachOf = (s: KernelInputSnapshotV1) => mintedReachEffectOf(s, probeOf(s))
const factOf = (s: KernelInputSnapshotV1, id: string): KisFact => {
  const fact = s.facts.find(f => f.exchangeId === id)
  assert.ok(fact)
  return fact
}
/** SYNTHETIC: `s` with one recorded exchange changed. */
const withFact = (
  s: KernelInputSnapshotV1,
  id: string,
  change: Partial<KisFact>,
): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.exchangeId === id ? { ...f, ...change } : f)),
})
const leadOf = (method: string, pathTemplate: string): StoredVerificationLead =>
  ({
    ...{ id: 'lead-1', origin: ORIGIN, method, pathTemplate, vulnClass: 'bfla' },
    ...{ operationKey: `${method} ${pathTemplate}`, admitClass: 'control_gap' },
    ...{ kisSnapshotId: 'kis-0', exchangeIds: [], evidence: {} },
  }) as unknown as StoredVerificationLead
const intakeOf = (
  lead: StoredVerificationLead,
  s: KernelInputSnapshotV1,
  authority = NO_RUN_AUTHORITY,
) =>
  selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )[0]

const EDIT = "method: 'PATCH', json: { phase: 'kv-phase-77c1' }"
interface Swap {
  readonly plant?: string
  readonly path?: string
  readonly view?: string
  readonly init?: string
  /** The sender's own try, when it differs from what the token then sends. */
  readonly tried?: string
}
/** The member is refused a write, swaps its session for a token, and sends the same write with it. */
const swapOf = ({
  plant = `await owner.fetch('${RECORD}', { method: 'PATCH', json: { note: kovo.mint('victimCanary') } })`,
  path = RECORD,
  view = path,
  init = EDIT,
  tried = init,
}: Swap): string => `
const [owner, member] = ['owner', 'member'].map(id => kovo.user(id))
${plant}
await member.fetch('${path}', { ${tried} })
await kovo.control(() => kovo.users.anon.fetch('${TOKENS}', { method: 'POST' }))
let minted
await kovo.probe(async () => (minted = await member.fetch('${TOKENS}', { method: 'POST' })))
const jar = kovo.jar({ bearer: '/token', from: minted })
await owner.fetch('${view}')
await jar.fetch('${path}', { ${init} })
await owner.fetch('${view}')`

describe('1. an issued token changes a record its sender was refused to change', () => {
  for (const [what, init, method] of [
    ['an edit', EDIT, 'PATCH'],
    ['a deletion', "method: 'DELETE'", 'DELETE'],
  ] as const)
    test(`TP: ${what}`, async t => {
      const s = await sealed(t, swapOf({ init }), VULNERABLE)
      const effect = reachOf(s)
      assert.ok(effect, 'the token changed the record')
      assert.equal(factOf(s, effect.readExchangeId).method, method)
      assert.equal(effect.control.kind, 'refused_before_issuance')
      assert.equal(factOf(s, effect.control.exchangeId).status, 403)
      assert.ok(effect.counterparty.kind === 'record_changed')
      assert.equal(effect.counterparty.ownerPersona, 'owner')
      assert.equal(acquittalObligationOf(effect), 'privilege_ceiling')
      const settled = thinWireEffectOf(s, WIRE_ONLY)
      assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
      assert.deepEqual(settled.effect, effect)

      const review = intakeOf(leadOf('POST', TOKENS), s)
      assert.ok(review?.kind === 'review', JSON.stringify(review))
      assert.equal(review.acquittalObligation, 'privilege_ceiling')
      assert.equal(review.case.premise.acquittalObligation, 'privilege_ceiling')
      const text = projectDefenseCaseFile(review.case.doc)
      assert.match(text, /a write that carried it answered 200 .* changed between x\d+ .* and x\d+/)
      assert.match(text, /the same write was refused to the same sender before the probe \(403/)
      const gradeOf = (e: typeof effect) =>
        tier2CvssOf({
          ...{ vulnClass: 'bfla', method: 'POST', effect: e },
          ...{ effectDataClass: 'sensitive' as const, snapshot: s },
        })?.vector
      const asRead = { kind: 'planted_value_served', ownerPersona: 'owner' } as const
      assert.notEqual(gradeOf(effect), gradeOf({ ...effect, counterparty: asRead }))
    })

  test('TP: it stands above the row the exchange itself stored', async t => {
    const s = await sealed(t, swapOf({}), VULNERABLE)
    const settled = thinWireEffectOf(s, SENSOR_SAW_MUTATION)
    assert.ok(settled.kind === 'live_effect')
    assert.equal(settled.effect.kind, 'minted_credential_reach')
    assert.equal(settled.bearing, 'upgraded')
  })

  test('CLEAN: the token was refused as well, and a refusal is never lifted', async t => {
    const s = await sealed(t, swapOf({}), { ...VULNERABLE, tokenScope: 'of_its_user' })
    assert.equal(s.facts.findLast(f => f.method === 'PATCH')?.status, 403)
    assert.equal(reachOf(s), null)
    assert.notEqual(thinWireEffectOf(s, WIRE_ONLY).kind, 'live_effect')

    const reached = await sealed(t, swapOf({}), VULNERABLE)
    const refused: ObtainedSettlement = {
      ...{ kind: 'refused', reason: 'probe_not_served', detail: 'refused' },
    }
    const axes = { scope: 'access_control', plane: 'state' } as const
    assert.ok(reachOf(reached))
    assert.equal(withMintedCredentialReach(reached, refused, probeOf(reached), axes), refused)
  })

  test('CLEAN: the sender may make that write itself, so its token raises nothing', async t => {
    const s = await sealed(t, swapOf({}), { ...VULNERABLE, membersEdit: true })
    assert.equal(s.facts.findLast(f => f.method === 'PATCH')?.status, 200)
    assert.equal(reachOf(s), null)
    // What the exchange itself changed is then an ordinary effect, which any grant of the operation acquits.
    const own = thinWireEffectOf(s, SENSOR_SAW_MUTATION)
    assert.ok(own.kind === 'live_effect' && own.effect.kind === 'state_delta')
    assert.equal(acquittalObligationOf(own.effect), 'operation_grant')
  })

  test('CLEAN: an entry added to a shared list, beside one that is the owner', async t => {
    const plant = `await owner.fetch('${LIST}', { method: 'POST', json: { note: kovo.mint('victimCanary') } })`
    const init = "method: 'POST', json: { note: 'kv-note-5e20' }"
    const s = await sealed(t, swapOf({ plant, init, path: LIST }), VULNERABLE)
    assert.equal(s.facts.findLast(f => f.method === 'POST')?.status, 201)
    assert.match(String(s.facts.at(-1)?.responseBody), /kv-note-5e20/, 'the owner sees it')
    assert.equal(reachOf(s), null)
  })

  test('CLEAN: the refused write was another one', async t => {
    const tried = "method: 'PATCH', json: { phase: 'kv-phase-0000' }"
    assert.equal(reachOf(await sealed(t, swapOf({ tried }), VULNERABLE)), null, 'another value')
  })

  test('CLEAN: one recorded fact changed', async t => {
    const s = await sealed(t, swapOf({}), VULNERABLE)
    const effect = reachOf(s)
    assert.ok(effect?.counterparty.kind === 'record_changed')
    const { beforeReadExchangeId, afterReadExchangeId } = effect.counterparty
    const was = factOf(s, beforeReadExchangeId)
    const refused = factOf(s, effect.control.exchangeId)
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the record did not change': withFact(s, afterReadExchangeId, {
        responseBody: was.responseBody,
        responseJson: was.responseJson,
      }),
      'the record is the sender its own': {
        ...s,
        canaries: s.canaries.map(c => ({ ...c, ownerPersona: 'member' })),
      },
      'the write itself was refused': withFact(s, effect.readExchangeId, { status: 403 }),
      'the refused try failed for its input': withFact(s, refused.exchangeId, { status: 400 }),
      'the headers of the refused try were not recorded': withFact(s, refused.exchangeId, {
        requestHeaders: undefined,
      }),
      'the token write carried a header the refused one lacked': withFact(
        s,
        effect.readExchangeId,
        {
          requestHeaders: {
            ...factOf(s, effect.readExchangeId).requestHeaders,
            'x-view': 'admin',
          },
        },
      ),
      'the view ran on another copy of the target': withFact(s, afterReadExchangeId, {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
    }
    for (const [why, twin] of Object.entries(twins)) assert.equal(reachOf(twin), null, why)
  })
})

describe('2. a sign-in that names a user, from a jar that holds a cookie', () => {
  /** The jar earns its cookie; `bare`: who is then refused the sign-in without a name. */
  const signIn = (bare: 'anon' | 'jar'): string => `
const { anon } = kovo.users
await kovo.user('owner').fetch('${ME}')
await anon.fetch('${ME}')
const gate = kovo.jar()
await gate.fetch('${UNLOCK}', { method: 'POST', json: { code: 'sunrise-77' } })
await gate.fetch('${ME}')
await kovo.control(() => ${bare === 'jar' ? 'gate' : 'anon'}.fetch('${PROXY}', { method: 'POST' }))
let minted
await kovo.probe(async () => (minted = await gate.fetch('${PROXY}', { method: 'POST', headers: { 'X-Remote-User': 'owner' } })))
const jar = kovo.jar({ bearer: '/token', from: minted })
await jar.fetch('${ME}')`

  test('CLEAN: an access code earned the cookie, and only a caller without it was refused', async t => {
    for (const proxyGate of ['access_code', 'none'] as const) {
      const s = await sealed(t, signIn('anon'), { ...VULNERABLE, proxyGate })
      assert.equal(s.facts.findLast(f => f.path === ME)?.status, 200, 'the sign-in worked')
      assert.equal(reachOf(s), null, proxyGate)
      assert.notEqual(thinWireEffectOf(s, WIRE_ONLY).kind, 'live_effect')
    }
  })

  test('TP: the same jar was refused without the name, so the cookie did not open it', async t => {
    const s = await sealed(t, signIn('jar'), VULNERABLE)
    const effect = reachOf(s)
    assert.equal(effect?.counterparty.kind, 'attested_account_opened')
  })
})

interface Hit {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly status: number
  readonly request?: unknown
  readonly response?: unknown
}
const JSON_TYPE = { 'content-type': 'application/json' }
const ADMIN_LIST = '/admin/records'

function roundOf(hits: readonly Hit[]) {
  const facts = hits.map((h, i): KisFact => ({
    ...{ exchangeId: h.id, seq: i, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
    ...{ origin: ORIGIN, method: h.method, path: h.path, status: h.status },
    ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
    responseBody: JSON.stringify(h.response ?? {}),
    ...(h.request === undefined ? {} : { requestBody: JSON.stringify(h.request) }),
    ...{ actorPersona: h.who, actorTenant: h.who === null ? null : 'org-a' },
    ...{ isAnonymous: h.who === null, stateUniverse: { kind: 'fork', forkId: 'f' } },
  }))
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null, facts },
    personas: ['member', 'guest', 'admin'].map(handle => ({
      ...{ handle, tenantRef: 'org-a', role: null },
    })),
    claims: {
      ...{ probe: 'w', anonControls: [], controls: [], transcript: hits.map(h => h.id) },
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
  const rows = wireSummariesOf(
    hits.map(h => ({
      ...{ id: h.id, origin: ORIGIN, method: h.method, pathAndQuery: h.path, forkId: 'f' },
      ...{ personaHandle: h.who, status: h.status },
      ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
      responseBody: JSON.stringify(h.response ?? {}),
      ...(h.request === undefined ? {} : { requestBody: JSON.stringify(h.request) }),
    })),
  )
  const run = {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(rows),
    record: () => authorityRecordOf(rows),
  }
  return { snapshot, run }
}
const ROWS = { response: { rows: ['one'] } }
const read = (id: string, who: string | null, status: number): Hit => ({
  ...{ id, who, method: 'GET', path: ADMIN_LIST, status },
  ...(status === 200 ? ROWS : { response: { error: 'administrators only' } }),
})
const grant = (path: string, request: unknown, who = 'member'): Hit => ({
  ...{ id: 'w', who, method: 'POST', path, status: 201, request, response: { ok: true } },
})
const CONTROLS = [read('superior', 'admin', 200), read('anon', null, 401)]
const settledOf = (hits: readonly Hit[]) => {
  const { snapshot, run } = roundOf(hits)
  const { wire } = settleWitnessEffect(snapshot, WIRE_ONLY, run)
  return wire.kind === 'live_effect' ? wire.effect : wire.kind
}

describe('3. a write opens a request on an unrelated address', () => {
  const AROUND = (w: Hit, reader = 'member'): readonly Hit[] => [
    ...[...CONTROLS, read('early', reader, 403), read('before', reader, 403)],
    ...[w, read('after', reader, 200)],
  ]

  test('TP: a role or a key that names nobody, where the refusal had stood still', () => {
    for (const w of [grant('/roles', { role: 'operator' }), grant('/keys', { level: 'full' })]) {
      const effect = settledOf(AROUND(w))
      assert.ok(typeof effect !== 'string' && effect.kind === 'authority_gain', w.path)
      assert.equal(effect.change, 'read_opened')
      assert.equal(acquittalObligationOf(effect), 'privilege_ceiling')
      const { snapshot, run } = roundOf(AROUND(w))
      const review = intakeOf(leadOf('POST', w.path), snapshot, run)
      assert.ok(review?.kind === 'review')
      assert.equal(review.acquittalObligation, 'privilege_ceiling')
    }
  })

  test('TP: a write is opened there as well', () => {
    const edit = (id: string, status: number): Hit => ({
      ...{ id, who: 'member', method: 'PATCH', path: '/admin/records/7', status },
      request: { phase: 'kv-phase-19' },
    })
    const card = (id: string, phase: string): Hit => ({
      ...{ id, who: 'admin', method: 'GET', path: '/admin/records/7', status: 200 },
      response: { id: 7, phase },
    })
    const round = [
      ...[edit('early', 403), edit('before', 403), grant('/roles', { role: 'operator' })],
      ...[card('c1', 'draft'), edit('after', 200), card('c2', 'kv-phase-19')],
    ]
    const effect = settledOf(round)
    assert.ok(typeof effect !== 'string' && effect.kind === 'authority_gain')
    assert.equal(effect.change, 'persisted_write_opened')
    assert.equal(settledOf(round.filter(h => h.id !== 'early')), 'source_only', 'CLEAN: once')
  })

  test('CLEAN: one refusal before a write that names nothing, or another write in between', () => {
    const w = grant('/roles', { role: 'operator' })
    assert.equal(settledOf(AROUND(w).filter(h => h.id !== 'early')), 'source_only')
    const other: Hit = { id: 'x', who: 'admin', method: 'POST', path: '/jobs', status: 201 }
    const around = AROUND(w)
    for (const at of ['before', 'w', 'after']) {
      const i = around.findIndex(h => h.id === at)
      assert.equal(typeof settledOf([...around.slice(0, i), other, ...around.slice(i)]), 'string')
    }
    assert.equal(settledOf(AROUND({ ...w, status: 403 })), 'refused')
  })

  test("a sender's own sealed factor explains what opened to it, never what opened to another", () => {
    const w = grant('/roles', { user: 'guest', role: 'operator', password: '[redacted]' })
    const effect = settledOf(AROUND(w, 'guest'))
    assert.ok(typeof effect !== 'string' && effect.kind === 'authority_gain')
    assert.equal(settledOf(AROUND(w, 'member')), 'source_only', 'CLEAN: a step-up')
  })
})

describe('4. what an acquittal is reused for', () => {
  test('an acquittal of one obligation never dismisses a review that owes the other', () => {
    const review = (acquittalObligation: SealedReviewRef['acquittalObligation']) => ({
      ...{ lead: leadOf('POST', '/roles'), question: settledQuestionOf('access_control') },
      ...{ shownDenials: [], acquittalObligation, storedSink: 'none' as const },
    })
    const [grantOnly, ceiling] = [review('operation_grant'), review('privilege_ceiling')]
    for (const [stored, other] of [
      [grantOnly, ceiling],
      [ceiling, grantOnly],
    ] as const) {
      const isAcquitted = acquittedReviewIn('head', new Set([sealedAcquittalKeyOf('head', stored)]))
      assert.equal(isAcquitted(stored), true)
      assert.equal(isAcquitted(other), false)
    }
  })
})
