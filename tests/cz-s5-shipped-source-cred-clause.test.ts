/**
 * Rung 1 (`<5s`, `$0`, loopback only): a credential the application ships in its own production source is no grant. Every
 * capsule is sealed by the production prove host over a live loopback app, and every citation is resolved in a real commit.
 *   - TP: the default a service token falls back to opens another user's record. The same read without it and with another
 *     token is refused, and the literal stands in the cited production lines, so the conviction stands;
 *   - CLEAN: a token the deployment overrides, a value nothing checks, a literal that only a test, seed or document holds, a
 *     comment, a credential the operator gave a persona, and a publishable key the claim check recognizes all stay unconvicted.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { isNonProductionPath } from '../src/server/core/fs/non-production-path.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { gatedCredentialOf } from '../src/server/verify/policy-corroboration/gated-credential.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { briefOfCase } from '../src/server/verify/policy-corroboration/prepared-pass.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  spanClaimProbeOf,
  spanClaimPromptOf,
  type SpanClaimFinding,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedEffectCase,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'

const SHIPPED = 'svc-Default-7f3a91c2e4'
const WRONG = 'svc-Another-0b5d77a1f9'
const RECORD = '/api/internal/records/17'

const GUARD = [
  'export const guard = (req, res, next) =>',
  "  req.get('x-service-token') === SERVICE_TOKEN ? next() : res.status(401).end()",
]
const FILES: Readonly<Record<string, readonly string[]>> = {
  'server/config.ts': [
    `export const SERVICE_TOKEN = process.env.SERVICE_TOKEN || '${SHIPPED}'`,
    ...GUARD,
  ],
  'server/env-only.ts': ['export const SERVICE_TOKEN = process.env.SERVICE_TOKEN', ...GUARD],
  'server/commented.ts': [`export const SERVICE_TOKEN = load() // was '${SHIPPED}'`, ...GUARD],
  'server/longer.ts': [`export const SERVICE_TOKEN = '${SHIPPED}-eu'`, ...GUARD],
  'tests/config.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'server/config.test.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'prisma/seed.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'docs/setup.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'src/main/java/com/example/app/Config.ts': [
    `export const SERVICE_TOKEN = '${SHIPPED}'`,
    ...GUARD,
  ],
  'server/docs/docs.service.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'samples/src/main/java/com/example/app/Config.ts': [
    `export const SERVICE_TOKEN = '${SHIPPED}'`,
    ...GUARD,
  ],
  'packages/sdk/examples/app.ts': [`export const SERVICE_TOKEN = '${SHIPPED}'`, ...GUARD],
  'README.md': [`Set SERVICE_TOKEN, e.g. '${SHIPPED}'.`, '', 'Then start the server.'],
}

let dir: string
let repo: PinnedRepo
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-cz-s5-'))
  for (const [path, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true })
    writeFileSync(join(dir, path), `${lines.join('\n')}\n`)
  }
  const identity = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  for (const args of [
    ['init', '-q'],
    ['add', '.'],
    ['commit', '-qm', 'fixture'],
  ])
    execFileSync('git', ['-C', dir, ...identity, ...args], { stdio: 'ignore' })
  const pin = await pinRepoIntake(dir, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  repo = pin.repo
})
after(() => rmSync(dir, { recursive: true, force: true }))
useAuthzLoopbackHost()

/** What the deployed service compares the presented token with (`null`: it compares nothing). */
async function serveApp(accepted: string | null): Promise<AppCopy> {
  let note = 'empty'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const { authorization = '' } = req.headers
      const isLetIn = accepted === null || req.headers['x-service-token'] === accepted
      if (!USERS.has(authorization) && !isLetIn) return send(401, { error: 'unauthenticated' })
      if (req.url !== RECORD) return send(404, { error: 'not_found' })
      if (req.method === 'PUT') note = String((JSON.parse(raw) as { note: unknown }).note)
      return send(200, { id: 17, owner: 'olga', note })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

const SCRIPT = `
const { anon } = kovo.users
const read = token => anon.fetch('${RECORD}', token ? { headers: { 'x-service-token': token } } : {})
await kovo.user('olga').fetch('${RECORD}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('${RECORD}')
await read('${WRONG}')
await kovo.control(() => read())
await kovo.probe(() => read('${SHIPPED}'))`

const probeOf = (s: KernelInputSnapshotV1): KisFact => {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}

/** The capsule the production host sealed for the round's anonymous probe. */
async function sealed(accepted: string | null): Promise<KernelInputSnapshotV1> {
  const { rows, out, why } = await proveOnForks({
    ...{ oracle: 'auth_bypass', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ serve: () => serveApp(accepted), script: SCRIPT },
  })
  assert.equal(out.confirmed, false, 'an ordinary credential never confirms at Tier 1')
  const row = rows.find(r => probeOf(r.snapshot).path === RECORD)
  assert.ok(row, why)
  return row.snapshot
}

const DRAW = () => hostDrawOf({ kind: 'seeded', seed: 1 })
function reviewOf(
  s: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[] = [],
): SealedEffectCase {
  const lead = {
    ...{ id: 'lead-1', origin: probeOf(s).origin, method: 'GET', pathTemplate: RECORD },
    ...{ operationKey: `GET ${RECORD}`, vulnClass: 'auth_bypass', kisSnapshotId: 'kis-0' },
    ...{ rejectCode: 'effect_policy_open', admitClass: 'premise_gap' },
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, s, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets, source: NO_SOURCE_FACTS },
    },
    DRAW(),
  )
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  return entry.case
}

const LABELS = DEFENSE_ATTORNEY_LABELS as LabelPermutation
const CONSISTENT: SpanClaimFinding = {
  ...{ kind: 'consistent', disclosedDataQuote: '"owner":"olga"' },
}
const convictionOn = (path: string) => ({
  violationCase: 'The guard accepts the token the application ships with.',
  steelmanDefense: 'The guard may accept this token by design.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'shipped_source_credential',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [
    { path, startLine: 1, endLine: 1, role: 'unguarded_path' },
    { path, startLine: 1, endLine: 3, role: 'restriction' },
  ],
})

/** How a conviction on the clause settles: `judged`, or the reason the host withholds it. */
function settle(
  sealedCase: SealedEffectCase,
  path = 'server/config.ts',
  spanClaim: SpanClaimFinding = CONSISTENT,
): string {
  const brief = briefOfCase(sealedCase, { leadId: 'lead-1', labels: LABELS })
  const parse = decodeSubmitVerdict(convictionOn(path), brief)
  if (parse.kind !== 'parsed') return parse.reason
  const probe = spanClaimProbeOf(sealedCase.doc)
  assert.ok(probe)
  const { effect, bearing } = sealedCase
  const settled = settleTier2Assessment({
    ...{ operation: `GET ${RECORD}`, packetSha256: '', premise: brief },
    ...{ intakeCommitSha: repo.intakeHeadSha, preWriteOwner: sealedCase.doc.preWriteOwner },
    ...{ thinWire: { kind: 'live_effect', effect, bearing }, probeResponse: probe.response },
    outcome: {
      ...{ kind: 'replied', reply: parse.reply, spanClaim },
      checks: verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, parse.reply.citations),
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

describe('a credential the application ships in production source', () => {
  test('TP: the fallback literal that opened another user’s record is judged', async () => {
    const s = await sealed(SHIPPED)
    const review = reviewOf(s)
    assert.equal(settle(review), 'judged')

    // Both readers are told what the wire shows, and neither is shown the value.
    const { gatedCredential } = review.doc
    assert.ok(gatedCredential !== 'none')
    assert.equal(gatedCredential.carrier, 'header x-service-token')
    assert.deepEqual(
      [gatedCredential.withoutValue.status, gatedCredential.withOtherValue.status],
      [401, 401],
    )
    const brief = briefOfCase(review, { leadId: 'lead-1', labels: LABELS })
    assert.ok(brief.caseFile.includes('gated credential (host-recorded)'))
    assert.ok(JSON.stringify(brief.verdictTool.parameters).includes('shipped_source_credential'))
    const parse = decodeSubmitVerdict(convictionOn('server/config.ts'), brief)
    const probe = spanClaimProbeOf(review.doc)
    assert.ok(parse.kind === 'parsed' && probe)
    const { user, probeJson } = spanClaimPromptOf(
      {
        ...parse.reply,
        review: { kind: 'sealed_effect', probe },
        ...{ readImpact: 'quote_owed', citedSpans: [] },
      },
      'standard',
    )
    assert.deepEqual(JSON.parse(probeJson).gatedCredential, gatedCredential)
    for (const text of [JSON.stringify(brief), user]) assert.ok(!text.includes(SHIPPED))

    // The host alone says where the literal stands.
    const withheld: Readonly<Record<string, string>> = {
      'server/env-only.ts': 'shipped_credential_unverified',
      'server/commented.ts': 'shipped_credential_unverified',
      'server/longer.ts': 'shipped_credential_unverified',
      'tests/config.ts': 'shipped_credential_unverified',
      'server/config.test.ts': 'shipped_credential_unverified',
      'prisma/seed.ts': 'shipped_credential_unverified',
      'docs/setup.ts': 'shipped_credential_unverified',
      'samples/src/main/java/com/example/app/Config.ts': 'shipped_credential_unverified',
      'README.md': 'no_restriction_span',
    }
    for (const [path, reason] of Object.entries(withheld))
      assert.equal(settle(review, path), reason, path)

    // TP: a package or module of the application may be named like a documentation or example tree.
    const source = { repo, liveness: LEXICAL_SPAN_LIVENESS }
    for (const path of ['src/main/java/com/example/app/Config.ts', 'server/docs/docs.service.ts']) {
      assert.equal(settle(review, path), 'judged', path)
      const once = createVerdictSubmissions(brief, source)
      assert.equal(once.submit(1, JSON.stringify(convictionOn(path))).kind, 'accepted', path)
    }
    // CLEAN: an example tree inside a package, which its path alone does not tell from a module: the claim check does.
    assert.equal(
      settle(review, 'packages/sdk/examples/app.ts', {
        kind: 'contradicted',
        detail: 'only example code holds the literal',
      }),
      'span_claim_mismatch',
    )

    // A live reviewer that cites other lines is asked once for the line that holds the literal.
    const live = createVerdictSubmissions(brief, source)
    const first = live.submit(1, JSON.stringify(convictionOn('server/env-only.ts')))
    assert.ok(first.kind === 'rejected')
    assert.match(first.toolResult, /shipped_credential_unverified/)
    assert.equal(live.submit(1, JSON.stringify(convictionOn('server/config.ts'))).kind, 'accepted')

    // CLEAN: a documented public client key, which only the claim check can tell.
    const detail = 'the cited line declares a publishable browser key'
    assert.equal(
      settle(review, 'server/config.ts', { kind: 'contradicted', detail }),
      'span_claim_mismatch',
    )

    // CLEAN: the operator gave the very value to a persona.
    const secrets = [{ value: SHIPPED, placeholder: '[persona:olga:secret]' }]
    assert.equal(gatedCredentialOf(s, secrets), null)
    assert.equal(settle(reviewOf(s, secrets)), 'restriction_basis_not_offered')

    // SYNTHETIC: the sealed round with one recorded fact changed.
    const edit = (
      is: (f: KisFact) => boolean,
      change: Partial<KisFact>,
    ): KernelInputSnapshotV1 => ({
      ...s,
      facts: s.facts.map(f => (is(f) ? { ...f, ...change } : f)),
    })
    const isProbe = (f: KisFact): boolean => f.exchangeId === s.claims.probe
    const isBare = (f: KisFact): boolean =>
      f.status === 401 && f.requestHeaders?.['x-service-token'] === undefined
    const isWrong = (f: KisFact): boolean => f.status === 401 && !isBare(f)
    assert.ok(s.facts.some(isBare) && s.facts.some(isWrong))
    const { wireAuthCustody: wire } = probeOf(s)
    assert.ok(wire?.kind === 'projected')
    const vaultSent = { ...wire, custody: { ...wire.custody, vaultSecretAbsent: false } }
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the shipped value was refused': edit(isProbe, { status: 401 }),
      'the bare request was served': edit(isBare, { status: 200 }),
      'another value was served': edit(isWrong, { status: 200 }),
      'another value was throttled': edit(isWrong, { status: 429 }),
      'the refused request differs elsewhere too': edit(isWrong, { query: { view: 'full' } }),
      'the refusals ran on another copy': edit(f => f.status === 401, {
        stateUniverse: { kind: 'fork', forkId: 'fork-other' },
      }),
      'the probe carried a vault secret': edit(isProbe, { wireAuthCustody: vaultSent }),
      'a persona sent the probe': edit(isProbe, { actorPersona: 'mia' }),
    }
    assert.ok(gatedCredentialOf(s, []))
    for (const [why, twin] of Object.entries(twins))
      assert.equal(gatedCredentialOf(twin, []), null, why)
  })

  test('CLEAN: a deployment that overrides the default refuses it', async () => {
    const s = await sealed('svc-Operator-5c19ab04d2')
    assert.equal(probeOf(s).status, 401)
    assert.equal(gatedCredentialOf(s, []), null)
  })

  test('CLEAN: a client key that no request is refused without', async () => {
    assert.equal(gatedCredentialOf(await sealed(null), []), null)
  })
})

test('a non-production path is told by a whole directory or file-name part', () => {
  for (const path of [
    'a/fixtures/x.ts',
    'examples/app.py',
    'src/config.example.ts',
    'db/seeds/k.rb',
    'src/database/seeds/users.ts',
    'docs/api/server.ts',
    'example.py',
    'src/test/java/com/example/app/Config.java',
    'examples/shop/src/main/java/com/example/app/Config.java',
  ])
    assert.ok(isNonProductionPath(path), path)
  for (const path of [
    'server/config.ts',
    'src/latest.ts',
    'app/seeding-plan.ts',
    'src/docstore/k.ts',
    'src/main/java/com/example/app/Config.java',
    'app/src/main/kotlin/com/example/app/Config.kt',
    'server/docs/config.ts',
    'src/samples/samples.service.ts',
    'src/docs.ts',
  ])
    assert.ok(!isNonProductionPath(path), path)
})
