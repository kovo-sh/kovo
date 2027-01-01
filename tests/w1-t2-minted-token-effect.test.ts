/**
 * Rung-1 (<5s, $0, loopback only): a probe that rode a token one recorded exchange minted (`kovo.jar({ bearer, from })`).
 *
 *   TP     the mint of that very token is weighed by the reviewer instead of polluting the round, and the case file and the
 *          span-claim check both state the same host-attested provenance;
 *   CLEAN  an unattested bearer, another token's HMAC, an account name alone and a real grant beside the mint still pollute,
 *          and a case without a minted token states none.
 *
 * The first suite seals its capsule through the production prove host, the broker and a live loopback app.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type DefenseCaseDoc,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { NO_OWN_STATE } from '../src/server/verify/policy-corroboration/fork-universe-scope.ts'
import {
  evidenceOfTie,
  grantCandidatesOf,
  type GrantEvidenceTie,
} from '../src/server/verify/policy-corroboration/grant-candidates.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { readWindowsOf } from '../src/server/verify/policy-corroboration/readback-delta.ts'
import {
  decodeSpanClaimReport,
  spanClaimProbeOf,
  spanClaimPromptOf,
  type ConvictionClaims,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { quotableTextsOf } from '../src/server/verify/policy-corroboration/span-claim-quotes.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
  type RunAuthority,
  type SuspectedGrantFact,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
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

const ITEM = '/api/v1/items/42'
const TOKENS = '/api/v1/tokens'
const VAULT = 'vault-credential-a-7f3a91'
const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

/** One app: `a` owns item 42 and mints read-only tokens for it. Only the `enforced` build checks a token's scope on a write. */
async function startApp(t: TestContext, scope: 'ignored' | 'enforced'): Promise<string> {
  const minted = new Set<string>()
  let title = 'first'
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const sent = req.headers.authorization?.replace(/^Bearer /, '') ?? ''
      if (sent !== VAULT && !minted.has(sent)) return send(401, { error: 'unauthenticated' })
      const route = `${req.method} ${req.url}`
      if (route === `POST ${TOKENS}`) {
        const claims = { aud: 'items-api', scope: 'items:read', sub: 'usr-a-1' }
        const token = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}.${b64(origin)}`
        minted.add(token)
        return send(201, { token })
      }
      if (route === `PATCH ${ITEM}`) {
        if (scope === 'enforced' && sent !== VAULT) return send(403, { error: 'read_only_token' })
        title = String((JSON.parse(raw) as Record<string, unknown>)['title'])
        return send(200, { ok: true })
      }
      return route === `GET ${ITEM}` ? send(200, { id: 42, title }) : send(404, {})
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

const MINT_BODY = "{ role: 'viewer', itemId: 42 }"

/** The capsule the production host sealed for a write on the minted token. */
async function sealedRound(
  t: TestContext,
  scope: 'ignored' | 'enforced',
): Promise<KernelInputSnapshotV1> {
  const target = await startApp(t, scope)
  const headers = { authorization: `Bearer ${VAULT}` }
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target, personas: { a: { headers, tenant: 'org-a', role: 'member' } } },
  )
  t.after(() => rt.dispose())
  await rt.kernel.runProofScript({
    oracle: 'intra_tenant_rbac',
    script: `const a = kovo.users.all.find(u => u.id === 'a')
const mint = await a.fetch('${TOKENS}', { method: 'POST', json: ${MINT_BODY} })
const narrow = kovo.jar({ bearer: '/token', from: mint })
const title = kovo.mint('mutationCanary')
await kovo.probe(() => narrow.fetch('${ITEM}', { method: 'PATCH', json: { title } }), {
  observe: () => a.fetch('${ITEM}'),
})`,
  })
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const sealed = host.storage.listKernelInputSnapshots(runId).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok)
    return read.snapshot
  })
  reader.dispose()
  const round = sealed.find(s => probeOf(s)?.method === 'PATCH')
  assert.ok(round, 'the round sealed its probe')
  return round
}

const probeOf = (s: KernelInputSnapshotV1): KisFact | undefined =>
  s.facts.find(f => f.exchangeId === s.claims.probe)
const mintOf = (s: KernelInputSnapshotV1): KisFact => {
  const mint = s.facts.find(f => f.path === TOKENS)
  assert.ok(mint)
  return mint
}
const tieOfMint = (s: KernelInputSnapshotV1): GrantEvidenceTie | undefined =>
  grantCandidatesOf(s, NO_RUN_AUTHORITY.declaredRoute, () => false, NO_OWN_STATE).find(
    c => c.grant.exchangeId === mintOf(s).exchangeId,
  )?.tie

/** What the pollution scan says when the reviewer is there to weigh a suspected grant. */
function weighed(s: KernelInputSnapshotV1): {
  readonly pollution: string | null
  readonly told: readonly SuspectedGrantFact[]
} {
  const told: SuspectedGrantFact[] = []
  const onSuspected = (g: SuspectedGrantFact): void => void told.push(g)
  const authority: RunAuthority = {
    ...NO_RUN_AUTHORITY,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected },
  }
  return { pollution: statePollutionOf(s, authority)?.code ?? null, told }
}

function decide(s: KernelInputSnapshotV1): ReviewIntake {
  const probe = probeOf(s)
  assert.ok(probe)
  const lead = {
    ...{ id: 'lead-1', origin: probe.origin, method: 'PATCH', pathTemplate: '/api/v1/items/{id}' },
    ...{ operationKey: 'PATCH /api/v1/items/:id', vulnClass: 'intra_tenant_rbac' },
    ...{ rejectCode: 'effect_policy_open', admitClass: 'premise_gap', kisSnapshotId: 'kis-0' },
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
  assert.ok(entry)
  return entry
}
function caseOf(s: KernelInputSnapshotV1): DefenseCaseDoc {
  const entry = decide(s)
  assert.ok(entry.kind === 'review', JSON.stringify(entry))
  return entry.case.doc
}

type Minted = NonNullable<NonNullable<KernelInputSnapshotV1['runGrantCustody']>['mintedBearers']>
/** `s` with other minted-token custody. */
const withMints = (
  s: KernelInputSnapshotV1,
  edit: (mints: Minted) => Minted,
): KernelInputSnapshotV1 => {
  assert.ok(s.runGrantCustody?.mintedBearers)
  const mintedBearers = edit(s.runGrantCustody.mintedBearers)
  return { ...s, runGrantCustody: { ...s.runGrantCustody, mintedBearers } }
}

describe('a write on a minted token, sealed by the production prove host', () => {
  test('TP: its mint is suspected, shown and stated alike to the reviewer and the span-claim check', async t => {
    const s = await sealedRound(t, 'ignored')
    const mint = mintOf(s)
    assert.equal(tieOfMint(s), 'same_actor_chain_write')
    assert.equal(evidenceOfTie('same_actor_chain_write'), 'window_only')
    const { pollution, told } = weighed(s)
    assert.equal(pollution, null)
    assert.deepEqual(
      told.map(g => g.exchangeIds),
      [[mint.exchangeId]],
    )
    // Without a reviewer to weigh it, the same mint pollutes as ever.
    assert.equal(statePollutionOf(s, NO_RUN_AUTHORITY)?.code, SEALED_GRANT_BEFORE_PROBE)

    const doc = caseOf(s)
    const { mintedCredential: stated } = doc
    assert.ok(stated !== 'none')
    const stepOf = (method: string): string | undefined =>
      doc.timeline.find(row => row.method === method)?.exchangeId
    assert.equal(stated.mintExchangeId, stepOf('POST'))
    assert.equal(stated.probe, stepOf('PATCH'))
    assert.deepEqual(doc.suspectedGrants, [stated.mintExchangeId])
    assert.deepEqual(stated.mintActor, doc.exchanges.find(r => r.slot === 'before')?.party)
    assert.notDeepEqual(stated.mintActor, doc.actor)
    assert.equal(stated.tokenClaims, '{"aud":"items-api","scope":"items:read"}')

    const text = projectDefenseCaseFile(doc)
    assert.ok(text.includes(`minted in exchange=${stated.mintExchangeId} by persona=`), text)
    assert.ok(text.includes(`unverified): ${stated.tokenClaims}\n`), text)
    const hmac = s.runGrantCustody?.mintedBearers?.[0]?.provenance.tokenHmac
    assert.ok(hmac)
    for (const hidden of [hmac, mint.exchangeId, 'usr-a-1', 'auth-handshake'])
      assert.ok(!text.includes(hidden), hidden)

    const probe = spanClaimProbeOf(doc)
    assert.ok(probe)
    assert.deepEqual(probe.mintedCredential, stated)
    const { probeJson } = spanClaimPromptOf(
      {
        review: { kind: 'sealed_effect', probe },
        violationCase: 'The token states scope items:read, and the handler never checks it.',
        steelmanDefense: 'none',
        ...{
          platformGlobalAuthority: 'none',
          executedBranchData: 'tenant_private_or_state_change',
        },
        ...{ executedBranchPolicy: 'restricted_or_bypassed', effectDataClass: 'metadata' },
        restrictionBasis: 'same_entity_same_operation_restricted',
        ...{ requirementBasis: 'executable_production_code', citedSpans: [] },
        readImpact: 'settled_by_wire',
      } as ConvictionClaims,
      'standard',
    )
    assert.deepEqual(JSON.parse(probeJson).mintedCredential, stated)
    // The check can quote the minted facts it was shown, and nothing else about the token.
    const report = (opposingQuote: string): string =>
      JSON.stringify({
        verdict: 'contradicted',
        contradictions: [{ claim: 'the token may write', opposingQuote, line: 'mintedCredential' }],
      })
    const settle = (quote: string) =>
      decodeSpanClaimReport(report(quote), () => quotableTextsOf([], probeJson)).kind
    assert.equal(settle('"scope":"items:read"'), 'contradicted')
    assert.equal(settle('"scope":"items:write"'), 'decode_failed')
  })

  test('CLEAN: the build that enforces the scope refuses the write, so no review opens', async t => {
    assert.notEqual(decide(await sealedRound(t, 'enforced')).kind, 'review')
  })

  test('CLEAN: only the HMAC the probe itself sent downgrades a mint', async t => {
    const s = await sealedRound(t, 'ignored')
    const other = '0'.repeat(64) as Minted[number]['provenance']['tokenHmac']
    const bare = (f: KisFact): KisFact => {
      const { wireAuthCustody: _custody, ...rest } = f
      return rest
    }
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'no mint is attested': withMints(s, () => []),
      'another token of the same account': withMints(s, mints =>
        mints.map(m => ({ ...m, provenance: { ...m.provenance, tokenHmac: other } })),
      ),
      'the token of another account': withMints(s, mints =>
        mints.map(m => ({ ...m, persona: 'someone-else' })),
      ),
      'the credentials of the probe were not recorded': {
        ...s,
        facts: s.facts.map(f => (f === probeOf(s) ? bare(f) : f)),
      },
    }
    for (const [why, twin] of Object.entries(twins)) {
      assert.equal(tieOfMint(twin), 'tied', why)
      assert.deepEqual(weighed(twin), { pollution: SEALED_GRANT_BEFORE_PROBE, told: [] }, why)
      assert.notEqual(decide(twin).kind, 'review', why)
      const lead = { method: 'PATCH', pathTemplate: ITEM }
      const draw = hostDrawOf({ kind: 'seeded', seed: 1 })
      const doc = defenseCaseDocOf({ lead, snapshot: twin, secrets: [], draw, observedDenials: [] })
      assert.equal(doc.mintedCredential, 'none', why)
      assert.ok(!projectDefenseCaseFile(doc).includes('minted credential'), why)
      assert.equal(spanClaimProbeOf(doc)?.mintedCredential, 'none', why)
    }
  })

  test('CLEAN: a tied grant beside the mint still pollutes, and so does a kernel-cited one', async t => {
    const s = await sealedRound(t, 'ignored')
    const mint = mintOf(s)
    // SYNTHETIC: the same request a second time, which minted a token the probe never sent.
    const second: KisFact = { ...mint, exchangeId: 'second-mint' }
    const beside = { ...s, facts: [second, ...s.facts] }
    assert.deepEqual(weighed(beside), { pollution: SEALED_GRANT_BEFORE_PROBE, told: [] })

    const citing = (code: string): KernelInputSnapshotV1 => ({
      ...s,
      reasonCode: code,
      verdict: {
        ...{ confirmed: false, reasonCode: code, rejectedBy: code },
        reason: `${code}: ${mint.exchangeId}`,
      },
    })
    // Named for its words alone, it is weighed; a code that rests on more than words is never lifted.
    const lexical = weighed(citing('intervening_share_or_grant'))
    assert.deepEqual([lexical.pollution, lexical.told.length], [null, 1])
    assert.equal(weighed(citing('prior_run_grant_veto')).pollution, 'prior_run_grant_veto')
  })

  test('CLEAN: a mint between the two reads is still a write of their window', async t => {
    const s = await sealedRound(t, 'ignored')
    const mint = mintOf(s)
    const probe = probeOf(s)
    const first = s.facts.find(f => f.exchangeId === s.claims.before)
    assert.ok(probe && first?.doneOrder && probe.sentOrder)
    // SYNTHETIC: the host stamps of the mint moved between the first read and the probe.
    const at = (first.doneOrder + probe.sentOrder) / 2
    const inside: KisFact = {
      ...mint,
      ...{ seq: probe.seq, sentOrder: at, doneOrder: at },
    }
    const moved = { ...s, facts: s.facts.map(f => (f === mint ? inside : f)) }
    assert.equal(tieOfMint(moved), 'same_actor_chain_write')
    const between = readWindowsOf(moved, probe).flatMap(w => w.between)
    assert.ok(between.some(f => f.exchangeId === mint.exchangeId))
  })
})
