/**
 * Rung-1 (<5s, $0, loopback only): a request whose answer only issues a credential, which then opens another user's data.
 *
 *   TP     the capsule the production prove host seals carries the probe's own token mint, the thin wire upgrades the bare
 *          answer to `minted_credential_reach`, and the reviewer and the span-claim check are told the same exchanges;
 *   CLEAN  each twin differs in one recorded fact (a write in between, the sender's own data, a public read, an ordinary
 *          sign-in with a vault secret, a sender ranked above the data's owner, a polluted run) and never carries that effect.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import { settleDbEffect } from '../src/server/core/ports/sealed-effect-witness.ts'
import type { MintedCredentialReachWitness } from '../src/server/core/ports/sealed-effect-witness.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { grantReadingOf } from './helpers/earlier-grants.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { withMintedCredentialReach } from '../src/server/verify/policy-corroboration/effect-upgrade.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { spanClaimProbeOf } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  thinWireEffectOf,
  type ObtainedSettlement,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { principalOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const EXCHANGE = '/api/token-exchange'
const NOTES = '/api/notes'
/** Reads that name no object, each served to one persona and refused to the other: what the wire ranks them on. */
const MEMBER_ONLY = '/api/roster'
const OWNER_ONLY = '/api/billing'
const OWNER = 'owner-vault-session-51c0'
const MEMBER = 'member-vault-session-82d7'

/** `Remote-User: admin` signs anyone in. `member` may swap its session for a token; its own session may not read notes. */
async function startApp(t: TestContext, notesArePublic: boolean): Promise<string> {
  const live = new Set<string>()
  const notes: string[] = []
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(body))
      }
      const bearer = String(req.headers.authorization ?? '').replace(/^Bearer /, '')
      const cookie = String(req.headers.cookie ?? '').replace(/^sid=/, '')
      if (req.url === EXCHANGE || req.url === '/api/cookie-exchange') {
        if (req.headers['remote-user'] !== 'admin' && bearer !== MEMBER)
          return send(401, { error: 'sign in first' })
        const token = `tok-${String(++minted).padStart(6, '0')}-${origin.split(':').at(-1)}-f3a9c1`
        live.add(token)
        return req.url === EXCHANGE
          ? send(200, { token })
          : send(200, { ok: true }, { 'set-cookie': `sid=${token}; Path=/; HttpOnly` })
      }
      if (req.url === '/api/settings') return send(200, { saved: true })
      if (req.url === MEMBER_ONLY || req.url === OWNER_ONLY) {
        const isServed = bearer === (req.url === MEMBER_ONLY ? MEMBER : OWNER)
        return isServed ? send(200, { entries: 3 }) : send(403, { error: 'not your role' })
      }
      if (req.url !== NOTES) return send(404, { error: 'not found' })
      if (req.method === 'POST') {
        if (bearer !== OWNER && bearer !== MEMBER) return send(401, { error: 'sign in first' })
        notes.push(String((JSON.parse(raw) as Record<string, unknown>)['note']))
        return send(201, { saved: true })
      }
      if (bearer === MEMBER) return send(403, { error: 'administrators only' })
      const isIn = bearer === OWNER || live.has(bearer) || live.has(cookie)
      return isIn || notesArePublic ? send(200, { notes }) : send(401, { error: 'sign in first' })
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

const plantAs = (who: string): string =>
  `await ${who}.fetch('${NOTES}', { method: 'POST', json: { note: kovo.mint('victimCanary') } })`
const FORGED = "{ method: 'POST', headers: { 'Remote-User': 'admin' } }"
const PRE_READ = `await anon.fetch('${NOTES}')`

interface Script {
  readonly jar?: string
  readonly plant?: string
  readonly early?: string
  readonly probe?: string
  readonly between?: string
  readonly read?: string
  readonly late?: string
}
const scriptOf = ({
  jar = "const jar = kovo.jar({ bearer: '/token' })",
  plant = plantAs('owner'),
  early = PRE_READ,
  probe = `await kovo.probe(() => jar.fetch('${EXCHANGE}', ${FORGED}))`,
  between = '',
  read = `await jar.fetch('${NOTES}')`,
  late = '',
}: Script): string => `
const { anon } = kovo.users
const [owner, member] = ['owner', 'member'].map(id => kovo.user(id))
${jar}
${plant}
${early}
await kovo.control(() => anon.fetch('${EXCHANGE}', { method: 'POST' }))
${probe}
${between}
${read}
${late}`

/** The member swaps its own session for a token, whose read shows what the member's session was refused. */
const SWAP: Script = {
  early: `await member.fetch('${NOTES}')`,
  probe: `let minted
await kovo.probe(async () => (minted = await member.fetch('${EXCHANGE}', { method: 'POST' })))
const narrow = kovo.jar({ bearer: '/token', from: minted })`,
  read: `await narrow.fetch('${NOTES}')`,
}

/** The capsule the production host sealed for the round's token exchange, and the run's counters. */
async function sealed(
  t: TestContext,
  script: Script = {},
  notesArePublic = false,
  memberTenant = 'org-a',
) {
  const target = await startApp(t, notesArePublic)
  const personaOn = (session: string, tenant: string) => ({
    headers: { authorization: `Bearer ${session}` },
    tenant,
    role: 'member',
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: { owner: personaOn(OWNER, 'org-a'), member: personaOn(MEMBER, memberTenant) },
    },
  )
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({ oracle: 'auth_bypass', script: scriptOf(script) })
  assert.equal(out.confirmed, false, 'no Tier 1 verdict rests on this witness')
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const [snapshot] = host.storage.listKernelInputSnapshots(runId).flatMap(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    return read.ok && probeOf(read.snapshot).status === 200 ? [read.snapshot] : []
  })
  reader.dispose()
  assert.ok(snapshot, `the round sealed its probe: ${JSON.stringify(out)}`)
  return { snapshot, counters: rt.counters() }
}

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}
const effectOf = (s: KernelInputSnapshotV1): MintedCredentialReachWitness | null =>
  mintedReachEffectOf(s, probeOf(s))
const settledOf = (s: KernelInputSnapshotV1) => thinWireEffectOf(s, WIRE_ONLY)
/** SYNTHETIC: the kernel reports that `by` landed between the round's own reads. */
const spoiled = (s: KernelInputSnapshotV1, by: string): KernelInputSnapshotV1 => {
  const code = 'intervening_mutation'
  const verdict = { ...s.verdict, reasonCode: code, rejectedBy: code, reason: `${code}: ${by}` }
  return { ...s, reasonCode: code, verdict } as KernelInputSnapshotV1
}
/** A row sensor bound to the run that attests, cleanly and in full, that no probe changed a row. */
const SENSOR_SAW_NO_CHANGE: SealedEffectSource = {
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => ({
      ...{ kind: 'db_row_noop', probeExchangeId, plane: 'db_row' },
      ...{ custody: 'bracketed_clean', captureIntegrity: 'complete', attestationSha256: 'a' },
    }),
  },
}
const factOf = (s: KernelInputSnapshotV1, id: string): KisFact => {
  const fact = s.facts.find(f => f.exchangeId === id)
  assert.ok(fact)
  return fact
}
const readsOf = (s: KernelInputSnapshotV1): readonly KisFact[] =>
  s.facts.filter(f => f.method === 'GET' && f.path === NOTES)
/** `s` with one recorded exchange changed. SYNTHETIC: every twin built with it states what it changed. */
const withFact = (
  s: KernelInputSnapshotV1,
  id: string,
  change: Partial<KisFact>,
): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.exchangeId === id ? { ...f, ...change } : f)),
})

/** The effect, and that the thin wire settles exactly it. */
function reached(s: KernelInputSnapshotV1): MintedCredentialReachWitness {
  const effect = effectOf(s)
  assert.ok(effect, 'the issued credential opened the read')
  const settled = settledOf(s)
  assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
  assert.deepEqual(settled.effect, effect)
  assert.deepEqual(effect.counterparty, { kind: 'planted_value_served', ownerPersona: 'owner' })
  return effect
}
function neverReached(s: KernelInputSnapshotV1, why: string): void {
  assert.equal(effectOf(s), null, why)
  const settled = settledOf(s)
  assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'accepted_write', why)
}

describe('an issued token opens another user data, sealed by the production prove host', () => {
  test("TP: the jar's own mint is sealed, the wire upgrades, and every reader is told the same", async t => {
    const { snapshot: s, counters } = await sealed(t)
    assert.ok((counters['coding_prove.host_gap.probe_mint_sealed'] ?? 0) > 0)
    const effect = reached(s)
    assert.equal(effect.carrier, 'bearer_token')
    assert.equal(effect.control.kind, 'refused_before_issuance')
    assert.equal(factOf(s, effect.readExchangeId).status, 200)
    assert.equal(factOf(s, effect.control.exchangeId).status, 401)
    assert.equal(admissibleKindOf(s, probeOf(s)), 'minted_credential_reach')

    const lead = {
      ...{ id: 'lead-1', origin: probeOf(s).origin, method: 'POST', pathTemplate: EXCHANGE },
      ...{ operationKey: `POST ${EXCHANGE}`, vulnClass: 'auth_bypass' },
      ...{ rejectCode: s.reasonCode, admitClass: 'premise_gap', kisSnapshotId: 'kis-0' },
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
    const { mintedReach: stated } = doc
    assert.ok(stated)
    const stepOf = (id: string): string | undefined => {
      const { method, path, status } = factOf(s, id)
      return doc.timeline.find(r => r.method === method && r.path === path && r.status === status)
        ?.exchangeId
    }
    assert.equal(stated.probe, stepOf(s.claims.probe))
    assert.equal(stated.read.exchangeId, stepOf(effect.readExchangeId))
    assert.equal(stated.refused.exchangeId, stepOf(effect.control.exchangeId))
    assert.deepEqual(spanClaimProbeOf(doc)?.mintedReach, stated)
    const text = projectDefenseCaseFile(doc)
    assert.ok(text.includes(`the answer to ${stated.probe} (probe, sent by persona=anonymous)`))
    assert.ok(text.includes('issued a bearer token, withheld here'))
    const hmac = s.runGrantCustody?.mintedBearers?.[0]?.provenance.tokenHmac
    assert.ok(hmac)
    for (const hidden of [hmac, effect.readExchangeId, 'auth-handshake', 'minted_credential_reach'])
      assert.ok(!text.includes(hidden), hidden)

    const graded = tier2CvssOf({
      ...{ vulnClass: 'auth_bypass', method: 'POST', effect },
      ...{ effectDataClass: 'sensitive', snapshot: s },
    })
    assert.ok(graded)
  })

  test('TP: a refusal without the token after it was issued stands in for an earlier one', async t => {
    const { snapshot } = await sealed(t, { early: '', late: PRE_READ })
    assert.equal(reached(snapshot).control.kind, 'refused_without_credential')
  })

  test('TP: a session cookie the probe was handed is such a credential', async t => {
    const { snapshot } = await sealed(t, {
      jar: 'const jar = kovo.jar()',
      probe: `await kovo.probe(() => jar.fetch('/api/cookie-exchange', ${FORGED}))`,
    })
    assert.equal(reached(snapshot).carrier, 'session_cookie')
  })

  test('CLEAN: a jar still rotates to a later token, and swapping one session for another is no sign-in bypass', async t => {
    const early = `${PRE_READ}\nawait jar.fetch('${EXCHANGE}', ${FORGED})\nawait jar.fetch('${NOTES}')`
    const { snapshot: s } = await sealed(t, { early })
    const tokens = readsOf(s).flatMap(f =>
      f.status === 200 && f.wireAuthCustody?.kind === 'projected'
        ? f.wireAuthCustody.custody.wireCredentialAtoms.map(a => a.valueHmac)
        : [],
    )
    assert.equal(new Set(tokens).size, 2, 'each read rode the token of the sign-in before it')
    const [mint, ...others] = s.runGrantCustody?.mintedBearers ?? []
    assert.deepEqual(others, [])
    assert.equal(mint?.provenance.mintExchangeId, s.claims.probe)
    assert.equal(mint.provenance.tokenHmac, tokens[1], 'the capsule names the token the jar holds')
    // The jar's first token rode the probe, so its answer may only renew the session the jar already had.
    neverReached(s, 'the probe presented a session')
  })

  test('CLEAN: another write between the exchange and the read may be what opened it', async t => {
    const between = "await anon.fetch('/api/settings', { method: 'POST', json: { open: true } })"
    neverReached((await sealed(t, { between })).snapshot, 'a write in between')
  })

  test('CLEAN: a write between the read and its only refused twin leaves that twin no control', async t => {
    const late = `await anon.fetch('/api/settings', { method: 'POST', json: { open: false } })\n${PRE_READ}`
    neverReached((await sealed(t, { early: '', late })).snapshot, 'a write before the refusal')
  })

  test('CLEAN: a read no refusal was recorded for, and one any caller is served', async t => {
    neverReached((await sealed(t, { early: '' })).snapshot, 'no refused twin')
    neverReached((await sealed(t, {}, true)).snapshot, 'a public read')
  })

  test('CLEAN: the read shows nobody else data', async t => {
    neverReached((await sealed(t, { plant: '' })).snapshot, 'no planted value')
  })
})

describe('one recorded fact changed', () => {
  test('CLEAN: own data, an ordinary sign-in, a seen token, another copy, and no attested mint', async t => {
    const { snapshot: s } = await sealed(t)
    const { readExchangeId, control } = reached(s)
    const probe = probeOf(s)
    const read = factOf(s, readExchangeId)
    assert.ok(probe.wireAuthCustody?.kind === 'projected')
    assert.ok(read.wireAuthCustody?.kind === 'projected')
    const { custody } = probe.wireAuthCustody
    const probeWire = (change: Partial<typeof custody>): KernelInputSnapshotV1 =>
      withFact(s, probe.exchangeId, {
        wireAuthCustody: { kind: 'projected', custody: { ...custody, ...change } },
      })
    const [atom] = read.wireAuthCustody.custody.wireCredentialAtoms
    assert.ok(atom && s.runGrantCustody)
    const ownedBy = (ownerPersona: string): KernelInputSnapshotV1 => ({
      ...s,
      canaries: s.canaries.map(c => ({ ...c, ownerPersona })),
    })
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the sender planted the value itself': ownedBy('anonymous'),
      'an account another jar opened planted it': ownedBy('auth-handshake:kovo.jar:other'),
      'the sign-in sent a vault secret': probeWire({ vaultSecretAbsent: false }),
      'whether it sent one was never scanned': probeWire({ vaultSecretAbsent: undefined }),
      'the exchange itself presented a session (a refresh)': probeWire({
        wireCredentialAtoms: [{ ...atom, valueHmac: 'f'.repeat(64) as typeof atom.valueHmac }],
      }),
      'the refused twin rode the very token': withFact(s, control.exchangeId, {
        wireAuthCustody: read.wireAuthCustody,
      }),
      'the read ran on another copy of the target': withFact(s, readExchangeId, {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
      'the host attests no mint': {
        ...s,
        runGrantCustody: { ...s.runGrantCustody, mintedBearers: [] },
      },
      'the credentials of the probe were not recorded': withFact(s, probe.exchangeId, {
        wireAuthCustody: null,
      }),
      'the read was answered as refused': withFact(s, readExchangeId, { status: 403 }),
    }
    for (const [why, twin] of Object.entries(twins)) assert.equal(effectOf(twin), null, why)
  })

  test('a signed-in sender: refused before its token was issued is the TP, its own data never is', async t => {
    const { snapshot: s } = await sealed(t, SWAP)
    const effect = effectOf(s)
    assert.equal(effect?.control.kind, 'refused_before_issuance')
    assert.deepEqual(effect.counterparty, { kind: 'planted_value_served', ownerPersona: 'owner' })
    const own = await sealed(t, { ...SWAP, plant: plantAs('member') })
    assert.equal(effectOf(own.snapshot), null, 'the member reads its own note')
    // An anonymous refusal only shows that the read needs an account, which the member has.
    const anonymous = await sealed(t, { ...SWAP, early: PRE_READ })
    assert.equal(effectOf(anonymous.snapshot), null, 'the member itself was never refused')
  })

  for (const [where, tenant] of [
    ['the same tenant', 'org-a'],
    ['another tenant', 'org-b'],
  ] as const) {
    /** The swap, after `readers` each asked for `path`; the member is of `tenant`, the data's owner of `org-a`. */
    const swapAfter = async (t: TestContext, path: string, readers: readonly string[]) => {
      const asked = readers.map(who => `await ${who}.fetch('${path}')`)
      const early = [SWAP.early, ...asked].join('\n')
      const { snapshot } = await sealed(t, { ...SWAP, early }, false, tenant)
      assert.equal(principalOf(snapshot, probeOf(snapshot)).tenant, tenant)
      const statuses = snapshot.facts.filter(f => f.path === path).map(f => f.status)
      return { snapshot, statuses }
    }

    test(`CLEAN: a sender of ${where} the wire ranks above the data owner may be meant to read it`, async t => {
      const { snapshot: s, statuses } = await swapAfter(t, MEMBER_ONLY, ['member', 'owner'])
      assert.deepEqual(statuses, [200, 403])
      neverReached(s, 'the sender outranks the owner')
      // SYNTHETIC: the owner was served that read as well, so nothing ranks the two and the effect is back.
      const refused = s.facts.find(f => f.path === MEMBER_ONLY && f.status === 403)
      assert.ok(refused)
      reached(withFact(s, refused.exchangeId, { status: 200 }))
    })

    test(`TP: a sender of ${where} the wire ranks below the data owner, or not at all`, async t => {
      const below = await swapAfter(t, OWNER_ONLY, ['owner', 'member'])
      assert.deepEqual(below.statuses, [200, 403])
      reached(below.snapshot)
      const unranked = await swapAfter(t, MEMBER_ONLY, ['member'])
      assert.deepEqual(unranked.statuses, [200])
      reached(unranked.snapshot)
    })
  }

  test('CLEAN: a refusal, a disclosure and a polluted run each stand as they are', async t => {
    const { snapshot: s } = await sealed(t)
    const effect = reached(s)
    const probe = probeOf(s)
    const axes = { scope: 'access_control', plane: 'state' } as const
    const served: ObtainedSettlement = {
      ...{ kind: 'source_only', bearing: 'wire_only' },
      witness: { kind: 'served_only', probeExchangeId: probe.exchangeId, status: 200 },
    }
    const upgraded = withMintedCredentialReach(s, served, probe, axes)
    assert.deepEqual(upgraded, { kind: 'obtained', effect, bearing: 'wire_only' })
    const standing: readonly ObtainedSettlement[] = [
      { kind: 'refused', reason: 'intervening_state_pollution', detail: 'a grant' },
      { kind: 'refused', reason: 'anonymous_public_object', detail: 'public' },
      { ...served, witness: { ...served.witness, kind: 'bare_answer' } },
      { ...served, witness: { ...served.witness, kind: 'bare_delta' } },
    ]
    for (const settled of standing)
      assert.equal(withMintedCredentialReach(s, settled, probe, axes), settled)
    for (const other of [
      { ...axes, scope: 'not_access_control' },
      { ...axes, plane: 'sink_boundary' },
    ] as const)
      assert.equal(withMintedCredentialReach(s, served, probe, other), served)

    // SYNTHETIC: before the round, the owner shared something with everyone.
    const plant = s.facts.find(f => f.method === 'POST' && f.path === NOTES)
    assert.ok(plant)
    const polluted = withFact(s, plant.exchangeId, { isShareOrGrantMutation: true })
    assert.deepEqual(settledOf(polluted), settledOf(s), 'the share is shown, and refuses nothing')
    assert.deepEqual(grantReadingOf(polluted).shown?.exchangeIds, [plant.exchangeId])
    const settled = settledOf(spoiled(s, plant.exchangeId))
    assert.ok(settled.kind === 'refused', JSON.stringify(settled))
    assert.equal(settled.reason, 'intervening_state_pollution')
  })

  test('TP: the settled wire keeps the reach of a token beside a sensor that saw no row change', async t => {
    const { snapshot: s } = await sealed(t)
    const effect = reached(s)
    assert.deepEqual(thinWireEffectOf(s, SENSOR_SAW_NO_CHANGE), {
      ...{ kind: 'live_effect', effect, bearing: 'fact_not_decisive' },
    })
  })

  test('CLEAN: beside that sensor, a token that opened nothing stays vetoed and a polluted run refused', async t => {
    const refusalOf = (s: KernelInputSnapshotV1): string => {
      const settled = thinWireEffectOf(s, SENSOR_SAW_NO_CHANGE)
      return settled.kind === 'refused' ? settled.reason : settled.kind
    }
    const { snapshot: s } = await sealed(t)
    const { readExchangeId } = reached(s)
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'no planted value': (await sealed(t, { plant: '' })).snapshot,
      'a public read': (await sealed(t, {}, true)).snapshot,
      'the read was refused': withFact(s, readExchangeId, { status: 403 }),
      'a claim on no access control': { ...s, oracle: 'race_condition' },
    }
    for (const [why, twin] of Object.entries(twins))
      assert.equal(refusalOf(twin), 'db_sensor_confirmed_noop', why)

    const plant = s.facts.find(f => f.method === 'POST' && f.path === NOTES)
    assert.ok(plant)
    assert.equal(refusalOf(spoiled(s, plant.exchangeId)), 'intervening_state_pollution')
  })

  test('a row sensor that saw no change never refutes a token a server signs without storing it', () => {
    const witness: MintedCredentialReachWitness = {
      ...{ kind: 'minted_credential_reach', probeExchangeId: 'p', carrier: 'bearer_token' },
      ...{ readExchangeId: 'r', control: { kind: 'refused_before_issuance', exchangeId: 'd' } },
      counterparty: { kind: 'planted_value_served', ownerPersona: 'owner' },
    }
    const settled = settleDbEffect(
      {
        kind: 'bound',
        effectForProbe: () => ({
          ...{ kind: 'db_row_noop', probeExchangeId: 'p', plane: 'db_row' },
          ...{ custody: 'bracketed_clean', captureIntegrity: 'complete', attestationSha256: 'a' },
        }),
      },
      'run',
      witness,
    )
    assert.deepEqual(settled, { kind: 'stands', witness, bearing: 'fact_not_decisive' })
  })
})
