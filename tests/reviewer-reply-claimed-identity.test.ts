/**
 * Rung 1 (`<5s`, `$0`, loopback only): one value let an anonymous probe in, and the same request without it and with another
 * value was refused. The wire does not say whether the value is a secret the guard checks or a name the guard believes, so
 * the reviewer states it from the source. The production prove host seals the round, and real commits hold the cited lines.
 *   - TP: a proxy-identity header the handler trusts as the caller. The name is a runtime user, no literal of any source;
 *   - CLEAN: a token each deployment sets, on the very same wire. Stated as a secret, or not stated, no finding stands.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import { briefOfCase } from '../src/server/verify/policy-corroboration/prepared-pass.ts'
import {
  pinRepoIntake,
  verifyCitedSpans,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedEffectCase,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  settleTier2Assessment,
  VERDICT_CONFIDENCES,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  ONE_WORKSPACE,
  proveOnForks,
  useAuthzLoopbackHost,
  USERS,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, offerOf, WIRE_ONLY } from './helpers/review-offer.ts'

const RECORD = '/api/records/17'
const TRUSTED = 'src/trusted-header.ts'
const CHECKED = 'src/checked-token.ts'
const FILES: Readonly<Record<string, readonly string[]>> = {
  [TRUSTED]: [
    'export const caller = async (req, res, next) => {',
    "  req.user = await users.findByName(req.get('remote-user'))",
    '  return req.user ? next() : res.status(401).end()',
    '}',
  ],
  [CHECKED]: [
    'export const guard = (req, res, next) =>',
    "  req.get('x-service-token') === process.env.SERVICE_TOKEN",
    '    ? next()',
    '    : res.status(401).end()',
  ],
}

let dir: string
let repo: PinnedRepo
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'kovo-claimed-identity-'))
  mkdirSync(join(dir, 'src'))
  for (const [path, lines] of Object.entries(FILES))
    writeFileSync(join(dir, path), `${lines.join('\n')}\n`)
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

/** One record: its signed-in users reach it, and so does whoever sends `accepted` in `header`. */
async function serveApp(header: string, accepted: string): Promise<AppCopy> {
  let note = 'empty'
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const { authorization = '' } = req.headers
      if (!USERS.has(authorization) && req.headers[header] !== accepted)
        return send(401, { error: 'unauthenticated' })
      if (req.url !== RECORD) return send(404, { error: 'not_found' })
      if (req.method === 'PUT') note = String((JSON.parse(raw) as { note: unknown }).note)
      return send(200, { id: 17, note })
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

/** The case the production intake opens on the round the production host sealed. */
async function reviewOf(header: string, accepted: string): Promise<SealedEffectCase> {
  const script = `
const { anon } = kovo.users
const read = value => anon.fetch('${RECORD}', value ? { headers: { '${header}': value } } : {})
await kovo.user('olga').fetch('${RECORD}', { method: 'PUT', json: { note: kovo.mint('victimCanary') } })
await kovo.user('olga').fetch('${RECORD}')
await read('nobody-here')
await kovo.control(() => read())
await kovo.probe(() => read('${accepted}'))`
  const { rows, out, why } = await proveOnForks({
    ...{ oracle: 'auth_bypass', tenants: ONE_WORKSPACE, guard: 'none' },
    ...{ serve: () => serveApp(header, accepted), script },
  })
  assert.equal(out.confirmed, false, 'advisory only, never Tier 1')
  const row = rows.find(
    ({ snapshot: s }) =>
      s.facts.find(f => f.exchangeId === s.claims.probe)?.requestHeaders?.[header] !== undefined,
  )
  assert.ok(row, why)
  const lead = {
    ...{ id: 'lead-1', origin: row.snapshot.facts[0]!.origin, method: 'GET' },
    ...{ pathTemplate: RECORD, operationKey: `GET ${RECORD}`, vulnClass: 'auth_bypass' },
    ...{ kisSnapshotId: 'kis-0', rejectCode: 'effect_policy_open', admitClass: 'premise_gap' },
  } as StoredVerificationLead
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: l => leadWitnessesOf([leadWitness(l, row.snapshot, 'kis-0')]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(entry?.kind === 'review', JSON.stringify(entry))
  assert.notEqual(entry.case.premise.gatedCredential, 'none', 'one value alone let the probe in')
  return entry.case
}

const findingOn = (path: string, stated: object = {}) => ({
  ...{ reasoning: 'What the code makes of the header decides.', ...statedAs('high') },
  ...{ citations: [{ path, startLine: 1, endLine: 4 }], ...stated },
})
const briefOf = (review: SealedEffectCase) =>
  briefOfCase(review, { leadId: 'lead-1', confidenceOrder: VERDICT_CONFIDENCES })
const liveOn = (review: SealedEffectCase) =>
  createVerdictSubmissions(briefOf(review), { repo, liveness: LEXICAL_SPAN_LIVENESS })

/** How the host settles one finding: `judged`, or the reason it withholds it. */
function settle(review: SealedEffectCase, args: object): string {
  const brief = briefOf(review)
  const parse = decodeSubmitVerdict(args, brief)
  if (parse.kind !== 'parsed') return parse.reason
  const { effect, bearing, doc } = review
  const settled = settleTier2Assessment({
    ...{ operation: `GET ${RECORD}`, packetSha256: '', premise: brief },
    ...{ intakeCommitSha: repo.intakeHeadSha, preWriteOwner: doc.preWriteOwner },
    thinWire: { kind: 'live_effect', effect, bearing },
    probeResponse: { kind: 'full', text: '{"id":17,"note":"kept"}' },
    outcome: {
      ...{ kind: 'replied', reply: parse.reply },
      checks: verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, parse.reply.citations),
    },
  })
  return settled.tier === 'judged' ? 'judged' : settled.reason
}

test('TP: a finding on a trusted proxy-identity header stands', async () => {
  const review = await reviewOf('remote-user', 'margaret')
  const identity = findingOn(TRUSTED, { presentedValue: 'claimed_identity' })
  assert.equal(settle(review, identity), 'judged')
  assert.equal(liveOn(review).submit(1, JSON.stringify(identity)).kind, 'accepted')

  // The field is offered only where one value let the probe in.
  assert.match(JSON.stringify(briefOf(review).verdictTool.parameters), /claimed_identity/)
  const ungated = decodeSubmitVerdict(identity, offerOf(VERDICT_CONFIDENCES))
  assert.ok(ungated.kind === 'malformed')
  assert.equal(ungated.reason, 'unexpected_key')

  // A reviewer that left the field out is told of it once, and its corrected verdict is taken.
  const live = liveOn(review)
  const first = live.submit(1, JSON.stringify(findingOn(TRUSTED)))
  assert.ok(first.kind === 'rejected')
  assert.match(first.toolResult, /presentedValue claimed_identity/)
  assert.equal(live.submit(1, JSON.stringify(identity)).kind, 'accepted')
})

test('CLEAN: a token each deployment sets stays withheld on the same wire', async () => {
  const review = await reviewOf('x-service-token', 'svc-Operator-5c19ab04d2')
  for (const stated of [{}, { presentedValue: 'secret' }]) {
    const args = findingOn(CHECKED, stated)
    assert.equal(settle(review, args), 'shipped_credential_unverified')
    assert.equal(liveOn(review).submit(1, JSON.stringify(args)).kind, 'rejected')
  }
  const unknown = findingOn(CHECKED, { presentedValue: 'trusted' })
  assert.equal(settle(review, unknown), 'presented_value_not_offered')
})
