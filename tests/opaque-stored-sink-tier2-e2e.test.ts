/**
 * Stored scripts served from a URL of their own (an uploaded file), end to end at `$0`. Every round is the real
 * `CodingProveHost` settling a real kernel evaluation, sealed by the live KIS taps; the session tests close a real run over
 * a real store and git intake. Only the target app, its browser and the reviewing model are scripted.
 *   ADMIT     the silent twin is another page, so Tier 1 refuses the round; a low, anonymous, peer or undeclared writer's
 *             script still opens one Tier 2 lead;
 *   REFUSE    a confirmed round, a fired twin, another method or origin, the writer's own view, a writer who outranks the
 *             viewer, and a privileged or undeclared writer's page opened without an account;
 *   FOLD      uploads through one input of one write, served under one declared route, buy one review; any other pair
 *             keeps two;
 *   SETTLE    an inline upload convicts, an intended HTML or SVG preview on the same wire acquits.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import {
  crossPrincipalStoredExecutionOf,
  isCrossPrincipalStoredExecution,
} from '../src/server/verify/leads/stored-sink-outranked-writer.ts'
import {
  acquittedReviewIn,
  sealedAcquittalKeyOf,
  withoutAcquitted,
} from '../src/server/verify/policy-corroboration/acquittal-cache.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import { declaredRouteReaderOf } from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  oneReviewPerProbeExchange,
  selectUnifiedReviewCandidates,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { closeScan } from './helpers/close-scan.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { backendOf, cite, scripted, verdict } from './helpers/post-loop-close.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  PRIVILEGED,
  sealed,
  select,
  settledRound,
  UNDECLARED,
  type RoundShape,
} from './helpers/stored-execution-round.ts'

type Capsule = KernelInputSnapshotV1
const PAGE_ALONE = 'clean_twin_not_same_page'
const MEMBERS: RoundShape = { writer: { privilege: 'member' }, viewer: { privilege: 'member' } }
const UPLOAD: RoundShape = { ...MEMBERS, servedUnder: '/files' }

async function roundOf(shape: RoundShape): Promise<Capsule> {
  const { request } = await settledRound(shape)
  assert.ok(request.family === 'browser_exec')
  return sealed(request, shape)
}
const admitted = (s: Capsule) => select(s).leads.map(l => [l.admitClass, l.reasonCode])

type LedgerFact = Awaited<ReturnType<typeof settledRound>>['request']['ledger'][number]
type Writer = 'low' | 'privileged' | 'undeclared' | 'anon'

/** A hop the broker attests carried no credential, under the handle a round may record for such a sender. */
function bare(f: LedgerFact, handle: 'anonymous' | null): LedgerFact {
  assert.ok(f.wireAuthCustody?.kind === 'projected')
  const custody = {
    ...f.wireAuthCustody.custody,
    wireCredentialAtoms: [],
    hostPersonaBinding: { kind: 'unbound' as const },
  }
  return {
    ...f,
    actorPersona: handle,
    wireAuthCustody: { kind: 'projected' as const, custody },
  }
}

/** The upload round sealed over an edited ledger, which is what the kernel replays. */
async function resealedUpload(
  writer: Writer,
  edit: (f: LedgerFact, hop: 'write' | 'probe' | 'twin' | 'other') => LedgerFact,
): Promise<Capsule> {
  const { request } = await settledRound(UPLOAD)
  assert.ok(request.family === 'browser_exec' && request.delivery === 'authorized_stored_write')
  const { sinkCustody, write, probe, controlTwin } = request
  const hops = new Map([
    [write, 'write'],
    [probe, 'probe'],
    [controlTwin, 'twin'],
  ] as const)
  const ledger = request.ledger.map(f => edit(f, hops.get(f.exchangeId) ?? 'other'))
  const execution = { kind: 'stored', writer } as const
  return sealed({ ...request, sinkCustody: { ...sinkCustody, execution }, ledger }, UPLOAD)
}

/** The upload round with its write sent without any credential. */
const anonymousUpload = (handle: 'anonymous' | null): Promise<Capsule> =>
  resealedUpload('anon', (f, hop) => (hop === 'write' ? bare(f, handle) : f))

/** The upload round whose pages a visitor without credentials opened, recorded under no persona. */
const visitedByNobody = (
  writer: Writer,
  edit: Parameters<typeof resealedUpload>[1] = f => f,
): Promise<Capsule> =>
  resealedUpload(writer, (f, hop) =>
    edit(hop === 'probe' || hop === 'twin' ? bare(f, null) : f, hop),
  )

describe('admission: a script whose silent twin is another page', () => {
  test('TP: a low writer, a peer and an undeclared writer each open one lead', async () => {
    const shapes: readonly (readonly [string, RoundShape])[] = [
      [PAGE_ALONE, UPLOAD],
      [PRIVILEGED, { ...UPLOAD, writer: { privilege: 'admin' }, viewer: { privilege: 'admin' } }],
      [UNDECLARED, { ...UPLOAD, writer: { privilege: null } }],
    ]
    for (const [code, shape] of shapes) {
      const s = await roundOf(shape)
      assert.equal(s.outcome, 'rejected')
      assert.equal(s.failedStage, code)
      assert.deepEqual(admitted(s), [['structural_block', code]])
    }
  })

  test('TP: an anonymous writer opens one, and so does a low writer seen by a visitor', async () => {
    for (const handle of ['anonymous', null] as const) {
      const anonymous = await anonymousUpload(handle)
      assert.equal(anonymous.failedStage, PAGE_ALONE)
      assert.deepEqual(admitted(anonymous), [['structural_block', PAGE_ALONE]], String(handle))
    }
    const visited = await roundOf({ ...UPLOAD, openedBy: 'anonymous' })
    assert.deepEqual(admitted(visited), [['structural_block', PAGE_ALONE]])
  })

  test('TP: a low writer seen by a credential-free visitor recorded under no persona opens one', async () => {
    const s = await visitedByNobody('low')
    const { causal } = s
    assert.ok(causal?.family === 'browser_exec' && causal.delivery === 'authorized_stored_write')
    const view = s.facts.find(f => f.exchangeId === causal.probe)
    assert.ok(view?.wireAuthCustody?.kind === 'projected')
    assert.deepEqual(view.wireAuthCustody.custody.wireCredentialAtoms, [])
    assert.equal(s.failedStage, PAGE_ALONE)
    assert.equal(isCrossPrincipalStoredExecution(s), true)
    assert.deepEqual(crossPrincipalStoredExecutionOf(s), {
      write: causal.write,
      probe: causal.probe,
      control: causal.controlTwin,
    })
    assert.deepEqual(admitted(s), [['structural_block', PAGE_ALONE]])
  })

  test('clean twin: that visitor opens none for any other writer, nor without its attestation', async () => {
    const plane = (f: LedgerFact) => {
      assert.ok(f.wireAuthCustody?.kind === 'projected')
      return f.wireAuthCustody.custody
    }
    const signedIn = await resealedUpload('low', f => f)
    const { causal } = signedIn
    assert.ok(causal?.family === 'browser_exec')
    const account = signedIn.facts.find(f => f.exchangeId === causal.probe)?.wireAuthCustody
    assert.ok(account?.kind === 'projected' && account.custody.wireCredentialAtoms.length > 0)
    const atoms = account.custody.wireCredentialAtoms
    const cases: Readonly<Record<string, Capsule>> = {
      privileged: await visitedByNobody('privileged'),
      undeclared: await visitedByNobody('undeclared'),
      anon: await visitedByNobody('anon', (f, hop) => (hop === 'write' ? bare(f, null) : f)),
      'a low writer recorded under no persona': await visitedByNobody('low', (f, hop) =>
        hop === 'write' ? { ...f, actorPersona: null } : f,
      ),
      'the view is bound to an account': await resealedUpload('low', (f, hop) =>
        hop === 'probe' ? { ...f, actorPersona: null } : f,
      ),
      'the view carried a credential of no account': await visitedByNobody('low', (f, hop) =>
        hop === 'probe'
          ? {
              ...f,
              wireAuthCustody: {
                kind: 'projected',
                custody: { ...plane(f), wireCredentialAtoms: atoms },
              },
            }
          : f,
      ),
      'the broker attests nothing of the view': await visitedByNobody('low', (f, hop) =>
        hop === 'probe'
          ? { ...f, wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' } }
          : f,
      ),
      'the writer looked itself': await resealedUpload('low', f => ({
        ...f,
        actorPersona: 'writer',
      })),
    }
    for (const [name, s] of Object.entries(cases))
      assert.equal(isCrossPrincipalStoredExecution(s), false, name)
  })

  test('clean twin: a visitor is the audience of a privileged or undeclared writer', async () => {
    for (const writer of [{ privilege: 'admin' }, { privilege: null }] as const)
      for (const servedUnder of ['/posts', '/files']) {
        const seen = await roundOf({ writer, viewer: { privilege: 'admin' }, servedUnder })
        assert.ok(crossPrincipalStoredExecutionOf(seen), 'an account of the same rank is none')
        const { probe } = seen.claims
        const visitor = { actorPersona: 'anonymous', actorTenant: null, actorRole: null }
        const s = {
          ...seen,
          facts: seen.facts.map(f => (f.exchangeId === probe ? { ...f, ...visitor } : f)),
        }
        assert.equal(crossPrincipalStoredExecutionOf(s), null)
        assert.deepEqual(admitted(s), [])
      }
    const announced = await roundOf({ ...UPLOAD, writer: { privilege: 'owner' } })
    assert.deepEqual(admitted(announced), [], 'nor is a lower-ranked member')
  })

  test('clean twin: a round Tier 1 confirms is no lead', async () => {
    const s = await roundOf(MEMBERS)
    assert.equal(s.outcome, 'confirmed')
    assert.equal(crossPrincipalStoredExecutionOf(s), null)
  })

  test('clean twin: a fired twin, another origin or method, and a self-view open none', async () => {
    const good = await roundOf(UPLOAD)
    const { causal } = good
    assert.ok(causal?.family === 'browser_exec' && causal.delivery === 'authorized_stored_write')
    const { sinkCustody, controlTwin } = causal
    const fired = {
      ...causal,
      sinkCustody: { ...sinkCustody, twin: { ...sinkCustody.twin, bindingInvoked: true } },
    }
    const control = (over: object) => ({
      ...good,
      facts: good.facts.map(f => (f.exchangeId === controlTwin ? { ...f, ...over } : f)),
    })
    const cases: Readonly<Record<string, unknown>> = {
      fired: { ...good, causal: fired },
      'another origin': control({ origin: 'http://127.0.0.1:10' }),
      'another method': control({ method: 'POST' }),
      'the control is not recorded': {
        ...good,
        facts: good.facts.filter(f => f.exchangeId !== controlTwin),
      },
      'the writer looked itself': {
        ...good,
        facts: good.facts.map(f => ({ ...f, actorPersona: 'writer' })),
      },
      'the viewer is unrecorded': {
        ...good,
        facts: good.facts.map(f =>
          f.exchangeId === causal.probe ? { ...f, actorPersona: null } : f,
        ),
      },
    }
    assert.ok(crossPrincipalStoredExecutionOf(good))
    for (const [name, s] of Object.entries(cases))
      assert.equal(crossPrincipalStoredExecutionOf(s as Capsule), null, name)
  })
})

const ROUTE = { method: 'GET', pathTemplate: '/files/{folder}/{name}', provenance: 'declared' }

/** The `n`-th upload of a run, its exchanges named apart from every other round's. */
async function uploadUnder(folder: string, n: number, inputField = 'text'): Promise<Capsule> {
  const s = await roundOf({ ...UPLOAD, servedUnder: `/files/${folder}`, inputField })
  return JSON.parse(JSON.stringify(s).replaceAll('"wire:', `"r${n}-wire:`)) as Capsule
}

/** `s` with its write sent to another operation. */
const writtenAt = (s: Capsule, path: string): Capsule => ({
  ...s,
  facts: s.facts.map(f => (f.method === 'POST' ? { ...f, path } : f)),
})

/** `s` with the value its write sent as `text` sent in the body `bodyOf` makes of it. */
const plantedIn = (s: Capsule, bodyOf: (script: string) => object): Capsule => ({
  ...s,
  facts: s.facts.map(f => {
    if (f.method !== 'POST') return f
    const sent = typeof f.requestBody === 'string' ? JSON.parse(f.requestBody) : f.requestBody
    const { text } = sent as { readonly text?: unknown }
    assert.ok(typeof text === 'string')
    return { ...f, requestBody: JSON.stringify(bodyOf(text)) }
  }),
})

function intakeOver(
  capsules: readonly Capsule[],
  templates: readonly string[],
  acquitted: ReadonlySet<string> = new Set(),
) {
  const origin = capsules[0]!.facts[0]!.origin
  const cases = new Map(
    capsules.map((s, i) => {
      const [lead] = select(s).leads
      assert.ok(lead)
      return [{ ...storedLeadOf('run', lead), id: `lead-${i}`, kisSnapshotId: `kis-${i}` }, s]
    }),
  )
  const declaredRoute = declaredRouteReaderOf(
    templates.map(pathTemplate => ({
      ...{ origin, method: 'GET', pathTemplate },
      provenance: 'declared' as const,
    })),
  )
  const input = {
    witnessesOf: (l: Parameters<typeof leadWitness>[0]) =>
      leadWitnessesOf([leadWitness(l, [...cases].find(([lead]) => lead === l)![1])]),
    ...{ observedDenialsOf: () => [], effects: WIRE_ONLY, source: NO_SOURCE_FACTS },
    authority: { ...NO_RUN_AUTHORITY, declaredRoute },
  }
  const leads = [...cases.keys()]
  const folded = oneReviewPerProbeExchange(
    { ...input, isAcquitted: acquittedReviewIn('head', acquitted), isConvicted: () => false },
    leads,
  )
  const reviews = selectUnifiedReviewCandidates(
    { ...input, leads, settledChoices: new Map(), secrets: [] },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(entry => {
    assert.ok(entry.kind === 'review', entry.kind)
    return entry
  })
  return { folded, reviews }
}

describe('one review per upload handler', () => {
  test('uploads through one write under one declared route fold, and share an acquittal', async () => {
    const two = [await uploadUnder('alpha', 1), await uploadUnder('beta', 2)]
    const { folded, reviews } = intakeOver(two, [ROUTE.pathTemplate])
    assert.deepEqual(
      reviews.map(r => r.lead.operationKey),
      ['GET /files/alpha/:id', 'GET /files/beta/:id'],
    )
    assert.deepEqual(
      folded.duplicates.map(d => [d.lead.id, d.reviewedAs.id]),
      [['lead-1', 'lead-0']],
    )
    assert.equal(new Set(reviews.map(r => sealedAcquittalKeyOf('head', r))).size, 1)
    assert.notEqual(
      sealedAcquittalKeyOf('head', reviews[0]!),
      sealedAcquittalKeyOf('next', reviews[0]!),
      'a new commit asks again',
    )
  })

  test('TP twins: no declared route, a tie, another route or another write keeps both reviews', async () => {
    const two = [await uploadUnder('alpha', 1), await uploadUnder('beta', 2)] as const
    const cases: Readonly<Record<string, readonly [readonly Capsule[], readonly string[]]>> = {
      'no route is declared': [two, []],
      'two routes tie': [two, ['/files/{folder}/{name}', '/{area}/alpha/{name}']],
      'each page has its own route': [two, ['/files/alpha/{name}', '/files/beta/{name}']],
      'another write planted it': [[two[0], writtenAt(two[1], '/avatars')], [ROUTE.pathTemplate]],
    }
    for (const [name, [capsules, templates]] of Object.entries(cases)) {
      const { folded, reviews } = intakeOver(capsules, templates)
      assert.equal(folded.leads.length, 2, name)
      assert.equal(new Set(reviews.map(r => sealedAcquittalKeyOf('head', r))).size, 2, name)
    }
  })

  test('TP twins: another input of the same write keeps both reviews, and its own acquittal key', async () => {
    const [a, b] = [await uploadUnder('alpha', 1), await uploadUnder('beta', 2)]
    const packed = (s: Capsule, field: string) =>
      plantedIn(s, script => ({ data: JSON.stringify({ [field]: script }) }))
    const pairs: Readonly<Record<string, readonly [Capsule, Capsule]>> = {
      'another field': [a, await uploadUnder('beta', 2, 'title')],
      'one field, then both': [a, plantedIn(b, text => ({ title: text, text }))],
      'a nested field': [a, plantedIn(b, text => ({ meta: { text } }))],
      'fields of a JSON document sent as text': [packed(a, 'text'), packed(b, 'title')],
    }
    for (const [name, pair] of Object.entries(pairs)) {
      const { folded, reviews } = intakeOver(pair, [ROUTE.pathTemplate])
      assert.equal(folded.leads.length, 2, name)
      assert.equal(new Set(reviews.map(r => sealedAcquittalKeyOf('head', r))).size, 2, name)
    }
    const titles = [await uploadUnder('alpha', 1, 'title'), await uploadUnder('beta', 2, 'title')]
    const same = intakeOver(titles, [ROUTE.pathTemplate])
    assert.equal(same.folded.leads.length, 1, 'the same other field still folds')
  })

  test('TP twin: on a resumed run an acquitted field never settles another field of the same write', async () => {
    const markup = await uploadUnder('alpha', 1, 'html')
    const { reviews: earlier } = intakeOver([markup], [ROUTE.pathTemplate])
    const acquitted = new Set(earlier.map(r => sealedAcquittalKeyOf('head', r)))
    const decisionsOn = (capsules: readonly Capsule[]) => {
      const { folded, reviews } = intakeOver(capsules, [ROUTE.pathTemplate], acquitted)
      assert.deepEqual(folded.duplicates, [], 'an acquitted lead stands for no other')
      return withoutAcquitted(reviews, 'head', { acquitted }).map(r =>
        r.kind === 'excluded' ? r.reason : r.kind,
      )
    }
    assert.deepEqual(
      decisionsOn([markup, await uploadUnder('beta', 2, 'title')]),
      ['already_acquitted', 'review'],
      'a new lead on another page',
    )
    assert.deepEqual(
      decisionsOn([await uploadUnder('alpha', 2, 'title')]),
      ['review'],
      'the same operation on a later capsule',
    )
  })

  test('the case file names both pages and the writer in neutral tokens', async () => {
    const { reviews } = intakeOver([await anonymousUpload('anonymous')], [])
    const doc = reviews[0]!.case.doc
    assert.ok(doc.storedExecution !== 'none')
    assert.notEqual(doc.storedExecution.write.party.persona, doc.storedExecution.view.party.persona)
    const text = projectDefenseCaseFile(doc)
    assert.match(text, /stored browser execution \(host-witnessed\)/)
    assert.match(text, /\/posts\//)
    assert.match(text, /\/files\//)
  })
})

const DONE: LiveRunSessionClose = {
  ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 },
  ...{ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null },
}
/** An upload handler that sends the stored bytes back inline. */
const INLINE_UPLOAD = verdict({
  violationCase: 'The handler serves any uploaded file inline on the application origin.',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'unescaped_stored_sink',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
})
/** The same wire, where the source is a preview whose users author the HTML or SVG they see. */
const INTENDED_PREVIEW = verdict({
  steelmanDefense: 'The handler previews the HTML or SVG its users are meant to author.',
  executedBranchPolicy: 'explicitly_open_branch',
  requirementBasis: 'executable_production_code',
})

/** A run that streams its reviews; every one is answered with `reply`. `laterField` carries the later script. */
async function streamed(t: TestContext, reply: AttorneyInvocation, laterField = 'text') {
  const s = await closeScan(t)
  const capsules = [await uploadUnder('alpha', 1), await uploadUnder('beta', 2, laterField)]
  const { origin } = capsules[0]!.facts[0]!
  const routeKey = `${ROUTE.method} ${ROUTE.pathTemplate}`
  const session = Object.assign(
    s.open('ahead', undefined, { backend: backendOf(() => ''), profiles: [] }),
    { routes: [{ ...ROUTE, origin, routeKey }] },
  )
  const argued: string[] = []
  const stream = createStreamingTier2Coordinator(
    session as Parameters<typeof createStreamingTier2Coordinator>[0],
    scripted(async ({ leadId }) => {
      argued.push(leadId)
      return reply
    }),
  )
  t.after(() => stream.dispose())
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  stream.start()
  const until = async (ready: () => boolean): Promise<void> => {
    const deadline = performance.now() + 10_000
    while (!ready()) {
      assert.ok(performance.now() < deadline, 'the stream never reviewed the upload')
      await new Promise(resolve => setTimeout(resolve, 5))
    }
  }
  s.seal(capsules[0]!)
  await until(() => argued.length === 1)
  s.seal(capsules[1]!)
  await until(() => s.leads().length === 2)
  await closeRunSession(
    session,
    DONE,
    () => undefined,
    null,
    (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
  )
  const events = s.storage.eventsAfter(s.runId, 0)
  for (const kind of ['seam.close.step_failed', TIER2_STREAM_FAULT_EVENT])
    assert.deepEqual(
      events.filter(e => e.kind === kind),
      [],
    )
  return {
    argued,
    leads: s.leads(),
    folded: events.filter(e => e.kind === TIER2_JUDGED_EVENT.leadDeduplicated),
    rows: s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId),
  }
}

describe('a real run: two uploads through one handler', () => {
  test('TP: an inline upload is reviewed once and convicts once', async t => {
    const { argued, leads, folded, rows } = await streamed(t, INLINE_UPLOAD)
    assert.equal(leads.length, 2, 'both leads stay stored')
    assert.equal(argued.length, 1)
    assert.equal(folded.length, 1)
    assert.equal(rows.length, 1)
  })

  test('clean twin: an intended HTML or SVG preview is reviewed once and reports nothing', async t => {
    const { argued, folded, rows } = await streamed(t, INTENDED_PREVIEW)
    assert.equal(argued.length, 1)
    assert.equal(folded.length, 1)
    assert.equal(rows.length, 0)
  })

  test('TP twin: an acquitted markup field leaves another field of the same write its own review', async t => {
    const { argued, leads, folded } = await streamed(t, INTENDED_PREVIEW, 'title')
    assert.deepEqual(argued.toSorted(), leads.map(l => l.id).toSorted())
    assert.equal(argued.length, 2)
    assert.equal(folded.length, 0)
  })
})
