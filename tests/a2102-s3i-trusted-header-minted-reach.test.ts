/**
 * Rung-1 (<5s, $0, loopback only): a sign-in behind a proxy trusts the user name a header states, and the token it answers
 * with opens that user's account. No planted value is on the wire, so only the account read shows whose data was reached.
 *
 *   TP     `X-Remote-User: admin` is answered with a token, the bare request with `401`, and the token opens
 *          `GET /api/admin/me`: Tier 1 refuses the round, and the sealed reach opens an advisory Tier 2 lead;
 *   CLEAN  the target checks a real secret (an API key, an access code, the user's own vault secret), or one recorded fact
 *          leaves it open whose account was read: no reach, and no lead.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { isHardDropRejectClass, readRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SIGN_IN = '/api/auth/proxy'
const ME = '/api/admin/me'
const BOSS = 'boss-vault-session-93ab'
const PEER = 'peer-vault-session-17fe'
const VALUE_GATED = 'probe_value_gated_credential_carrier'

/** What the sign-in lets in, and as whom. The first two trust a stated name; the others check a secret. */
type SignIn = 'trusts_name' | 'trusts_name_in_body' | 'checks_api_key' | 'checks_access_code'

interface App {
  readonly signIn: SignIn
  /** The account page shows its reader, or the administrator of the workspace to every member. */
  readonly page: 'own_account' | 'workspace'
}
const VULNERABLE: App = { signIn: 'trusts_name', page: 'own_account' }

async function startApp(t: TestContext, { signIn, page }: App): Promise<string> {
  const users = new Map([
    [BOSS, 'admin'],
    [PEER, 'peer'],
  ])
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const headerOf = (name: string): string => String(req.headers[name] ?? '')
      const signedInAs = (): string | null => {
        switch (signIn) {
          case 'trusts_name':
            return headerOf('x-remote-user') || null
          case 'trusts_name_in_body':
            return raw === '' ? null : ((JSON.parse(raw) as { user?: string }).user ?? null)
          case 'checks_api_key':
            return headerOf('x-api-key') === 'pre-shared-5521-key' ? 'admin' : null
          case 'checks_access_code':
            return headerOf('x-access-code') === 'sunrise-77' ? 'admin' : null
        }
      }
      if (req.url === '/api/settings') return send(200, { saved: true })
      if (req.url === SIGN_IN) {
        const user = signedInAs()
        if (user !== 'admin' && user !== 'peer') return send(401, { error: 'sign in first' })
        const token = `tok-${String(++minted).padStart(6, '0')}-${origin.split(':').at(-1)}-b81d44`
        users.set(token, user)
        return send(200, { token })
      }
      const reader = users.get(headerOf('authorization').replace(/^Bearer /, ''))
      if (req.url !== ME) return send(404, { error: 'not found' })
      if (reader === undefined) return send(401, { error: 'sign in first' })
      return send(200, { username: page === 'workspace' ? 'admin' : reader, theme: 'dark' })
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

interface Script {
  readonly init?: string
  /** The sign-in with another value, which the target refuses beside the bare one. */
  readonly wrong?: string
  readonly setup?: string
  readonly between?: string
}
const scriptOf = ({
  init = "headers: { 'X-Remote-User': 'admin' }",
  wrong = '',
  setup = `await boss.fetch('${ME}')`,
  between = '',
}: Script): string => `
const { anon } = kovo.users
const [boss, peer] = ['boss', 'peer'].map(id => kovo.user(id))
${setup}
await anon.fetch('${ME}')
await kovo.control(() => anon.fetch('${SIGN_IN}', { method: 'POST' }))
${wrong === '' ? '' : `await anon.fetch('${SIGN_IN}', { method: 'POST', ${wrong} })`}
let minted
await kovo.probe(async () => (minted = await anon.fetch('${SIGN_IN}', { method: 'POST', ${init} })))
const jar = kovo.jar({ bearer: '/token', from: minted })
${between}
await jar.fetch('${ME}')`

/** The capsule the production prove host sealed for the round, its verdict, and the leads the wire selects from it. */
async function sealed(t: TestContext, script: Script = {}, app: App = VULNERABLE) {
  const target = await startApp(t, app)
  const personaOf = (session: string, principalIdentifier: string) => ({
    ...{ headers: { authorization: `Bearer ${session}` }, principalIdentifier },
    ...{ tenant: 'org-a', role: 'member' },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: { boss: personaOf(BOSS, 'admin'), peer: personaOf(PEER, 'peer') } },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script: scriptOf(script) })
  assert.equal(out.confirmed, false, 'advisory only, never Tier 1')
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const rows = host.storage.listKernelInputSnapshots(runId).flatMap(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    return read.ok ? [{ id: row.id, snapshot: read.snapshot }] : []
  })
  reader.dispose()
  const snapshot = rows.at(-1)?.snapshot
  assert.ok(snapshot, `the round sealed its probe: ${JSON.stringify(out)}`)
  return { out, snapshot, selected: selectWireLeads({ rows, confirmed: [] }) }
}
type Round = Awaited<ReturnType<typeof sealed>>

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}
const effectOf = (s: KernelInputSnapshotV1) => mintedReachEffectOf(s, probeOf(s))
const readBy = (s: KernelInputSnapshotV1, who: string): KisFact => {
  const read = s.facts.find(f => f.path === ME && f.actorPersona === who)
  assert.ok(read)
  return read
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

function reached({ snapshot: s }: Round) {
  const effect = effectOf(s)
  assert.ok(effect, 'the issued token opened the account')
  assert.deepEqual(effect.counterparty, {
    kind: 'attested_account_opened',
    targetPersona: 'boss',
    ownerMeExchangeId: readBy(s, 'boss').exchangeId,
  })
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
  assert.deepEqual(settled.effect, effect)
  return effect
}
function neverReached({ snapshot: s, selected }: Round, why: string): void {
  assert.equal(probeOf(s).status, 200, `${why}: the sign-in itself was answered`)
  assert.equal(effectOf(s), null, why)
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'accepted_write', why)
  assert.ok(!selected.leads.some(l => l.admitClass === 'control_gap'), why)
}

describe('a sign-in that trusts a stated name opens the account of that name', () => {
  test('TP: Tier 1 refuses the value-gated header, and the reach opens an advisory lead', async t => {
    const round = await sealed(t, { wrong: "headers: { 'X-Remote-User': 'nobody' }" })
    assert.equal(round.out.reasonCode, VALUE_GATED, JSON.stringify(round.out))
    const { snapshot: s, selected } = round
    const effect = reached(round)
    assert.equal(effect.carrier, 'bearer_token')
    assert.equal(effect.control.kind, 'refused_before_issuance')
    assert.deepEqual(
      selected.leads.map(l => [l.admitClass, l.reasonCode]),
      [['control_gap', VALUE_GATED]],
    )

    const lead = {
      ...{ id: 'lead-1', origin: probeOf(s).origin, method: 'POST', pathTemplate: SIGN_IN },
      ...{ operationKey: `POST ${SIGN_IN}`, vulnClass: 'auth_bypass' },
      ...{ rejectCode: s.reasonCode, admitClass: 'control_gap', kisSnapshotId: 'kis-0' },
    } as StoredVerificationLead
    const [entry] = selectUnifiedReviewCandidates(
      {
        leads: [lead],
        witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
        ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
        ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.ok(entry?.kind === 'review', JSON.stringify(entry))
    const { doc } = entry.case
    const own = doc.mintedReach?.ownAccountRead
    assert.ok(own)
    const text = projectDefenseCaseFile(doc)
    assert.ok(text.includes(`as that persona's own read shows it in ${own.exchangeId}`), text)
    assert.ok(!text.includes('a value the harness planted as persona='), 'nothing was planted')
  })

  test('TP: the bare request was refused, and the name may stand in the body', async t => {
    reached(await sealed(t))
    const app: App = { signIn: 'trusts_name_in_body', page: 'own_account' }
    reached(await sealed(t, { init: "json: { user: 'admin' }" }, app))
  })

  test('TP: another member is shown an account of its own there', async t => {
    const setup = `await boss.fetch('${ME}')\nawait peer.fetch('${ME}')`
    reached(await sealed(t, { setup }))
  })
})

describe('clean twins', () => {
  test('CLEAN: a pre-shared API key and an access code are secrets, not names', async t => {
    const key: App = { signIn: 'checks_api_key', page: 'own_account' }
    const code: App = { signIn: 'checks_access_code', page: 'own_account' }
    const keyed = { init: "headers: { 'X-API-Key': 'pre-shared-5521-key' }" }
    neverReached(await sealed(t, keyed, key), 'an API key')
    const wrongKey = "headers: { 'X-API-Key': 'guess' }"
    const gatedKey = await sealed(t, { ...keyed, wrong: wrongKey }, key)
    neverReached(gatedKey, 'an API key, beside a refused wrong one')
    assert.deepEqual(gatedKey.selected.leads, [], 'no lead either')
    const wrong = "headers: { 'X-Access-Code': 'guess' }"
    const coded = { init: "headers: { 'X-Access-Code': 'sunrise-77' }" }
    const gated = await sealed(t, { ...coded, wrong }, code)
    assert.equal(gated.out.reasonCode, VALUE_GATED, JSON.stringify(gated.out))
    neverReached(gated, 'an access code, beside a refused wrong one')
    assert.deepEqual(gated.selected.leads, [], 'the reject code alone opens no lead')
    neverReached(await sealed(t, coded, code), 'an access code')
    const named = "headers: { 'X-Remote-User': 'admin', 'X-Access-Code': 'sunrise-77' }"
    neverReached(await sealed(t, { init: named }, code), 'a name beside a code')
  })

  test('CLEAN: a page that names the administrator to every member is nobody account', async t => {
    const setup = `await boss.fetch('${ME}')\nawait peer.fetch('${ME}')`
    const app: App = { signIn: 'trusts_name', page: 'workspace' }
    neverReached(await sealed(t, { setup }, app), 'a workspace page')
  })

  test('CLEAN: no own read of the account, and another write in between', async t => {
    neverReached(await sealed(t, { setup: '' }), 'nothing shows whose account it is')
    const between = "await anon.fetch('/api/settings', { method: 'POST', json: { open: true } })"
    neverReached(await sealed(t, { between }), 'a write in between')
  })

  test('CLEAN: one recorded fact changed', async t => {
    const { snapshot: s } = await sealed(t)
    const effect = effectOf(s)
    assert.ok(effect && s.runGrantCustody)
    const probe = probeOf(s)
    assert.ok(probe.wireAuthCustody?.kind === 'projected')
    const { custody } = probe.wireAuthCustody
    const scanned = (vaultSecretAbsent: boolean | undefined): KernelInputSnapshotV1 =>
      withFact(s, probe.exchangeId, {
        wireAuthCustody: { kind: 'projected', custody: { ...custody, vaultSecretAbsent } },
      })
    const control = s.facts.find(f => f.path === SIGN_IN && f.status === 401)
    assert.ok(control)
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the sign-in sent a vault secret': scanned(false),
      'whether it sent one was never scanned': scanned(undefined),
      'the host attests no identity': {
        ...s,
        runGrantCustody: { ...s.runGrantCustody, personaIdentities: [] },
      },
      'the bare sign-in was not refused': withFact(s, control.exchangeId, { status: 500 }),
      'the headers of the refused sign-in were not recorded': withFact(s, control.exchangeId, {
        requestHeaders: undefined,
      }),
      'the own read ran on another copy of the target': withFact(s, readBy(s, 'boss').exchangeId, {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
      'the account shows another user': withFact(s, effect.readExchangeId, {
        responseBody: JSON.stringify({ username: 'peer', theme: 'dark' }),
        responseJson: { username: 'peer', theme: 'dark' },
      }),
    }
    for (const [why, twin] of Object.entries(twins)) assert.equal(effectOf(twin), null, why)
  })

  test('CLEAN: the reject code alone never admits a round', () => {
    const read = readRejectCode(VALUE_GATED)
    assert.deepEqual(read, { kind: 'registered', code: VALUE_GATED, cls: 'flash_suppliable' })
    assert.ok(isHardDropRejectClass('flash_suppliable'))
  })
})
