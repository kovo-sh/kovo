/**
 * A mail or webhook a probe alone caused is the disclosure its own answer never showed (rung 1, `$0`, SYNTHETIC app). Every
 * proof runs over the production in-process seam on loopback forks of `app-c`, whose exports are queued, answered `202`
 * and mailed into the real lab capture planes after the answer; the review is read as a close reads it:
 *   1. another team's export mailed or posted to an address the prober supplied reaches the reviewer as a disclosure;
 *   2. every safe twin of it stays unwitnessed: a filtered export, a digest to the account's own mailbox, a notice about
 *      what the prober had read, a notice to somebody else, a cut journal, a second write in the window;
 *   3. the attribution refuses what a loopback round cannot stage: another fork, another carrier, altered bytes;
 *   4. a sealed row reads back exactly as it was written, and lifts no refusal and no other fork's probe;
 *   5. the fact check of a conviction is shown the same delivery the reviewer was, and told how to read it.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import type { SealedDeliveryFact } from '../src/server/core/ports/sealed-effect-witness.ts'
import { sealedEffectsOf } from '../src/server/orchestration/run-session-judged.ts'
import { MockHttpSink } from '../src/server/runtime/lab/ext-mock-http.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import {
  EMPTY_ISSUANCE_LEDGER,
  idpIssuanceLedgerPlane,
} from '../src/server/runtime/lab/ext-oidc-issuance-ledger.ts'
import type { LabExtPlaneCapturePort } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  recordSealedDeliveries,
  SealedDeliveryFactsRepository,
} from '../src/server/storage/repos/sealed-delivery-facts.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-text.ts'
import {
  attributeSealedDeliveries,
  type DeliveryAttributionInput,
  type DeliveryRecord,
  type DeliveryRunRow,
} from '../src/server/verify/policy-corroboration/delivery-attribution.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  SPAN_CLAIM_SYSTEM_PROMPT,
  spanClaimProbeOf,
  spanClaimPromptOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS } from './helpers/review-offer.ts'

useAuthzLoopbackHost()

const BUDGET = 1 << 20
const PEER = { kind: 'loopback_tcp', peerIp: '127.0.0.1' } as const

/** The lab's real capture planes, and the two ways an app reaches them. */
function lab() {
  const sensors = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
  const smtp = MockSmtpInbox.create(BUDGET, Date.now, sensors)
  const http = MockHttpSink.create(BUDGET, Date.now, sensors)
  const port: LabExtPlaneCapturePort = {
    ...{ smtp, http, sensors },
    oidc: idpIssuanceLedgerPlane({ snapshotIssuanceLedger: () => EMPTY_ISSUANCE_LEDGER }),
    execObserver: {
      fence: async () => ({ kind: 'unavailable', reason: 'bpf_daemon_absent', detail: 'test' }),
    },
  }
  const mail = (to: string, text: string): void => {
    const session = smtp.openSession('lab-mock-smtp', PEER)
    session.feed(Buffer.from(`EHLO app\r\nMAIL FROM:<app@lab.test>\r\nRCPT TO:<${to}>\r\nDATA\r\n`))
    // An attached file, as mail libraries send one: its bytes never spell the text.
    const body = Buffer.from(text).toString('base64')
    const head =
      'Subject: Your export\r\nContent-Type: text/csv\r\nContent-Transfer-Encoding: base64'
    session.feed(Buffer.from(`${head}\r\n\r\n${body}\r\n.\r\nQUIT\r\n`))
  }
  const post = (path: string, text: string): void => {
    const headers: [string, string][] = [['content-type', 'application/json']]
    const body = Buffer.from(JSON.stringify({ text }))
    http.handle({ method: 'POST', path, headers, body }, PEER)
  }
  return { port, mail, post }
}
type Lab = ReturnType<typeof lab>

/** `any_team`: the flaw under test. `own_team`: an export holds the asker's rows. `digest`: it goes to the account's mailbox. */
type Exports = 'any_team' | 'own_team' | 'digest'

/** Each user's notes are their team's. An export is queued, and leaves a moment after its `202`. */
const appC =
  (exports: Exports, { mail, post }: Lab) =>
  async (): Promise<AppCopy> => {
    const notes: { readonly team: string; readonly text: string }[] = []
    const contact = new Map<string, string>()
    const server = createServer((req, res) => {
      let raw = ''
      req.on('data', c => (raw += String(c)))
      req.on('end', () => {
        const send = (status: number, body: unknown): void => {
          res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
        }
        const who = USERS.get(req.headers.authorization ?? '')
        if (who === undefined) return send(401, { error: 'login' })
        const body = (raw === '' ? {} : JSON.parse(raw)) as Record<string, string>
        const [, , kind, team = ''] = (req.url ?? '').split('/')
        const textOf = (of: string): string =>
          notes.flatMap(n => (n.team === of ? [n.text] : [])).join('\n')
        if (kind === 'notes' && req.method === 'POST') {
          notes.push({ team: who, text: body['note'] ?? '' })
          return send(201, { ok: true })
        }
        // The shared board: every signed-in user reads it.
        if (kind === 'board') return send(200, { text: textOf(team) })
        if (kind === 'contact') {
          contact.set(who, body['email'] ?? '')
          return send(200, { ok: true })
        }
        if (kind === 'exports' && req.method === 'POST') {
          send(202, { queued: true })
          const text = `${textOf(exports === 'own_team' ? who : team)}\n${body['label'] ?? ''}`
          const { hook, email = contact.get(who) } = body
          setTimeout(() => {
            if (hook !== undefined) post(hook, text)
            else mail(exports === 'digest' ? `${who}@app-c.test` : (email ?? ''), text)
          }, 5)
          return
        }
        // Answers once the queue has drained.
        if (kind === 'exports') return void setTimeout(() => send(200, { pending: 0 }), 40)
        return send(404, { error: 'not_found' })
      })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const close = async (): Promise<void> => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    }
    return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
  }

const PLANT = `
await kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: String(kovo.mint('victimCanary')) } })
const to = String(kovo.mint('mutationCanary', { format: 'email' }))
const drained = () => kovo.user('mia').fetch('/api/exports')
`
const probe = (json: string): string =>
  `kovo.probe(() => kovo.user('mia').fetch('/api/exports/olga', { method: 'POST', json: ${json} }))`
const EXPORT = `${PLANT}
await ${probe('{ email: to }')}
await drained()
`

interface Round {
  readonly script?: string
  readonly exports?: Exports
  /** Rewrites the bound plane port. */
  readonly planes?: (port: LabExtPlaneCapturePort) => LabExtPlaneCapturePort
}

/** One rejected proof, and what the review of its own leads decides on what the run stored. */
async function reviewed({ script = EXPORT, exports = 'any_team', planes = p => p }: Round) {
  const planted = lab()
  const { out, rows, stored, why } = await proveOnForks({
    ...{ oracle: 'bfla', script, guard: 'none', tenants: TWO_WORKSPACES },
    ...{
      serve: appC(exports, planted),
      planeCaptures: { kind: 'bound', port: planes(planted.port) },
    },
  })
  assert.equal(out.confirmed, false, why)
  const { storage, runId } = stored
  const last = rows.at(-1)
  assert.ok(last, why)
  const { snapshot } = last
  const probeId = snapshot.claims.probe
  const sealed = new SealedDeliveryFactsRepository(storage, runId).ofProbe(probeId)
  const lead = {
    ...{ id: 'lead-1', origin: snapshot.facts[0]!.origin, method: 'POST' },
    ...{ pathTemplate: '/api/exports/{id}', kisSnapshotId: last.id, operationKey: '' },
    ...{ admitClass: null, rejectCode: null, exchangeIds: [], evidence: {} },
  } as unknown as StoredVerificationLead
  const effects = sealedEffectsOf({
    ...({ run: { id: runId }, graph: { storage } } as unknown as Parameters<
      typeof sealedEffectsOf
    >[0]),
  })
  const [intake] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot)]),
      observedDenialsOf: () => [],
      ...{ effects, authority: NO_RUN_AUTHORITY, secrets: [], source: NO_SOURCE_FACTS },
      settledChoices: new Map(),
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  assert.ok(intake)
  const admitted = selectWireLeads({ rows, confirmed: [] }).leads.length
  return { out, why, sealed, intake, snapshot, probeId, effects, admitted, runId, storage }
}

/** The disclosure the review argues, and its case file. */
async function disclosed(round: Round, plane: 'a mail' | 'an HTTP callback', link: RegExp) {
  const r = await reviewed(round)
  const { intake, sealed, probeId, snapshot, why } = r
  assert.equal(sealed.length, 1, why)
  assert.ok(r.admitted > 0, why)
  assert.ok(intake.kind === 'review', JSON.stringify(intake))
  const { effect, doc } = intake.case
  assert.deepEqual(effect, {
    ...{ kind: 'disclosure', probeExchangeId: probeId },
    bearing: { kind: 'principal', mint: 'counterparty' },
    carrier: { kind: 'sealed_delivery', delivery: sealed[0] },
  })
  const ranOn = snapshot.facts.find(f => f.exchangeId === probeId)?.stateUniverse
  assert.deepEqual(ranOn, { kind: 'fork', forkId: sealed[0]!.forkId })
  const text = projectDefenseCaseFile(doc)
  const [line, ...more] = text.split('\n').filter(l => l.startsWith('delivery the probe caused'))
  assert.equal(more.length, 0)
  assert.ok(line?.includes(`the application sent ${plane};`), text)
  assert.match(line, link)
  for (const id of [probeId, sealed[0]!.forkId, sealed[0]!.deliveryId])
    assert.ok(!text.includes(id))
  return r
}

/** Nothing was sealed, and the lead stays unwitnessed. */
async function unwitnessed(round: Round) {
  const { sealed, intake, why } = await reviewed(round)
  assert.deepEqual(sealed, [], why)
  assert.ok(intake.kind === 'excluded', JSON.stringify(intake))
  assert.equal(intake.reason, 'unwitnessed_source_only')
}

const TO_SUPPLIED = /it went to an address no other recorded request sent/

describe('1. a delivery only the probe caused reaches the reviewer as a disclosure', () => {
  test("another team's export, mailed to an address the prober supplied", async () => {
    const { out, why } = await disclosed({}, 'a mail', TO_SUPPLIED)
    assert.ok(!(out.hint ?? '').includes('NOT yet sealed'), why)
  })
  test('the same export posted to a webhook the prober supplied', async () => {
    const script = `${PLANT}
const hook = '/sink/' + String(kovo.mint('mutationCanary', { format: 'slug' }))
await ${probe('{ hook }')}
await drained()
`
    await disclosed({ script }, 'an HTTP callback', TO_SUPPLIED)
  })
  test('the address was set before: a marker only the probe sent ties the mail to it', async () => {
    const script = `${PLANT}
await kovo.user('mia').fetch('/api/contact', { method: 'PUT', json: { email: to } })
await ${probe("{ label: String(kovo.mint('mutationCanary')) }")}
await drained()
`
    await disclosed({ script }, 'a mail', /it carried a value no other recorded request sent/)
  })
})

describe('2. a safe twin stays unwitnessed', () => {
  test("an export that holds the asker's own rows", () => unwitnessed({ exports: 'own_team' }))
  test("an approved digest to the account's own mailbox", () => unwitnessed({ exports: 'digest' }))
  test('a notice about a thread the prober had already read', () =>
    unwitnessed({
      script: `${PLANT}
await kovo.user('mia').fetch('/api/board/olga')
await ${probe('{ email: to }')}
await drained()
`,
    }))
  test('a notice to somebody else, though it carries the marker of the probe', () =>
    unwitnessed({
      script: `${PLANT}
await ${probe("{ email: 'watcher@app-c.test', label: String(kovo.mint('mutationCanary')) }")}
await drained()
`,
    }))
  test('a sensor journal that lost a record', () =>
    unwitnessed({
      planes: port => ({
        ...port,
        sensors: {
          envelopeFor: kind => ({ ...port.sensors.envelopeFor(kind), status: 'truncated' }),
          envelopeSince: (kind, from) => port.sensors.envelopeSince(kind, from),
          status: () => 'truncated',
          telemetry: () => port.sensors.telemetry(),
          watchSecret: secret => port.sensors.watchSecret(secret),
        },
      }),
    }))
  test('another write that may have been in flight as the mail left', () =>
    unwitnessed({
      script: `${PLANT}
await Promise.all([
  ${probe('{ email: to }')},
  kovo.user('olga').fetch('/api/notes', { method: 'POST', json: { note: 'later' } }),
])
await drained()
`,
    }))
})

const [ADDRESS, MARKER, SECRET] = ['qa-7f3k@lab.test', 'mark-5d1c', 'victim-92ab']
const TEXT = `${SECRET}\n${MARKER}`
const row = (over: Partial<DeliveryRunRow> & { readonly exchangeId: string }): DeliveryRunRow => ({
  ...{ forkId: 'fork-1', actorPersona: 'mia', requestText: '', mayHaveWritten: false },
  answer: { kind: 'whole', text: '{}' },
  ...over,
})
const PLANTED = row({
  ...{ exchangeId: 'plant', actorPersona: 'olga', requestText: SECRET, mayHaveWritten: true },
})
const PROBE = row({
  ...{ exchangeId: 'w', requestText: `${ADDRESS} ${MARKER}`, mayHaveWritten: true },
})
const MAILED = {
  ...{ kind: 'smtp_delivery', hostOrder: 4, orderEpochId: 'epoch-1', monotonicNs: '350' },
  ...{ mailSeq: 1, mailFrom: 'app@lab.test', rcptTo: [ADDRESS] },
  content: { kind: 'digest', sha256: createHash('sha256').update(TEXT).digest('hex') },
} as unknown as DeliveryRecord

/** A round of two hops: the owner plants (sent 1, done 2), the prober probes (sent 3, done 4); the mail lands at 350. */
const attributed = (over: Partial<DeliveryAttributionInput> = {}) =>
  attributeSealedDeliveries({
    probeExchangeId: 'w',
    rows: () => [PLANTED, PROBE],
    deliveries: [MAILED],
    addresses: [ADDRESS],
    causeMints: [ADDRESS, MARKER],
    counterpartyMints: [SECRET],
    contentOf: () => ({ bytes: Buffer.from(TEXT), text: TEXT }),
    round: [PLANTED, PROBE],
    order: {
      orderStampOf: id => {
        const monotonicNs = id === 'plant' ? '200' : id === 'w' ? '400' : null
        return monotonicNs === null
          ? undefined
          : ({ kind: 'stamped', stamp: { orderEpochId: 'epoch-1', monotonicNs } } as never)
      },
      roundOrderOf: id =>
        id === 'plant'
          ? { sentOrder: 1, doneOrder: 2 }
          : id === 'w'
            ? { sentOrder: 3, doneOrder: 4 }
            : { sentOrder: null, doneOrder: null },
      roundNsOf: () => null,
    },
    ...over,
  })
const withRow = (over: Parameters<typeof row>[0]) =>
  attributed({ rows: () => [PLANTED, PROBE, row(over)] })

describe('3. the attribution fails closed', () => {
  test('its base case is sealed on the fork, probe and digest it was recorded under', () => {
    assert.deepEqual(attributed(), [
      {
        ...{ forkId: 'fork-1', causeExchangeId: 'w', plane: 'smtp', link: 'cause_only_address' },
        deliveryId: 'plane:smtp:epoch-1:4',
        contentSha256: createHash('sha256').update(TEXT).digest('hex'),
      },
    ])
  })
  const sent = { exchangeId: 'other', requestText: ADDRESS }
  for (const [name, facts] of [
    ['the same address sent on another fork', withRow({ ...sent, forkId: 'fork-2' })],
    ['the same address sent under no attested fork', withRow({ ...sent, forkId: null })],
    ['the same address sent by another persona', withRow({ ...sent, actorPersona: 'olga' })],
    [
      'a probe with no attested fork',
      attributed({ rows: () => [PLANTED, { ...PROBE, forkId: null }] }),
    ],
    [
      'a mail that also went to somebody else',
      attributed({ deliveries: [{ ...MAILED, rcptTo: [ADDRESS, 'olga@app-c.test'] } as never] }),
    ],
    ['a mail to nobody', attributed({ deliveries: [{ ...MAILED, rcptTo: [] } as never] })],
    [
      'bytes the journal did not seal',
      attributed({ contentOf: () => ({ bytes: Buffer.from('else'), text: TEXT }) }),
    ],
    [
      'a mail that landed before the probe was sent',
      attributed({ deliveries: [{ ...MAILED, monotonicNs: '150' } as never] }),
    ],
    [
      'a clock of another epoch',
      attributed({ deliveries: [{ ...MAILED, orderEpochId: 'epoch-2' } as never] }),
    ],
    [
      'a value the probe itself sent',
      attributed({
        rows: () => [PLANTED, { ...PROBE, requestText: `${PROBE.requestText} ${SECRET}` }],
      }),
    ],
    [
      'an answer to the prober that was not kept whole',
      withRow({ exchangeId: 'cut', answer: { kind: 'not_kept' } }),
    ],
    [
      'a value an anonymous caller was shown',
      withRow({ exchangeId: 'anon', actorPersona: null, answer: { kind: 'whole', text: SECRET } }),
    ],
    [
      'a write of another worker on the same fork',
      withRow({ exchangeId: 'worker-2', actorPersona: 'olga', mayHaveWritten: true }),
    ],
  ] as const)
    test(`${name} seals nothing`, () => assert.deepEqual(facts, []))

  for (const [name, facts] of [
    [
      'a write on another fork',
      withRow({ exchangeId: 'far', forkId: 'fork-2', actorPersona: 'olga', mayHaveWritten: true }),
    ],
    [
      'the owner reading its own value',
      withRow({ exchangeId: 'own', actorPersona: 'olga', answer: { kind: 'whole', text: SECRET } }),
    ],
    [
      'an answer cut before the value was planted',
      attributed({
        rows: () => [row({ exchangeId: 'early', answer: { kind: 'not_kept' } }), PLANTED, PROBE],
      }),
    ],
  ] as const)
    test(`${name} does not hide the delivery`, () => assert.equal(facts.length, 1))
})

describe('4. a sealed row', () => {
  test('reads back exactly as written, for its own probe and run alone', async () => {
    const { storage, runId, sealed, probeId } = await reviewed({})
    const fact: SealedDeliveryFact = {
      ...{ forkId: 'kovo_fork_00000000000000ab', causeExchangeId: randomUUID(), plane: 'webhook' },
      ...{ deliveryId: `plane:webhook:${randomUUID()}:7`, link: 'cause_only_mint' },
      contentSha256: createHash('sha256').update(randomUUID()).digest('hex'),
    }
    recordSealedDeliveries(storage, runId, [fact])
    const reader = new SealedDeliveryFactsRepository(storage, runId)
    assert.deepEqual(reader.ofProbe(fact.causeExchangeId), [fact])
    assert.deepEqual(reader.ofProbe(probeId), sealed)
    assert.deepEqual(new SealedDeliveryFactsRepository(storage, 'x').ofProbe(probeId), [])
  })

  test('is read as the effect of its own probe on its own fork, and lifts no refusal', async () => {
    const { snapshot, sealed, runId, probeId } = await reviewed({})
    const [fact] = sealed
    assert.ok(fact)
    const settle = (delivery: SealedDeliveryFact, capsule = snapshot) => {
      const port = { kind: 'deliveries', deliveriesOf: () => [delivery] } as const
      const settled = thinWireEffectOf(capsule, { runId, port })
      return settled.kind === 'refused' ? settled.reason : settled.kind
    }
    assert.equal(settle(fact), 'live_effect')
    assert.equal(settle({ ...fact, forkId: 'kovo_fork_9999999999999999' }), 'source_only')
    assert.equal(settle({ ...fact, causeExchangeId: 'another' }), 'source_only')
    const refusedProbe = {
      ...snapshot,
      facts: snapshot.facts.map(f => (f.exchangeId === probeId ? { ...f, status: 403 } : f)),
    }
    assert.equal(settle(fact, refusedProbe), 'probe_not_served')
  })
})

describe('5. the fact check of a conviction', () => {
  /** The PROBE the check reads, as its message states it. */
  const shownProbe = (doc: Parameters<typeof spanClaimProbeOf>[0]) => {
    const probe = spanClaimProbeOf(doc)
    assert.ok(probe)
    const prompt = spanClaimPromptOf(
      {
        review: { kind: 'sealed_effect', probe },
        violationCase: "The export mailed another team's rows to the caller.",
        steelmanDefense: 'The export may be meant for anyone.',
        platformGlobalAuthority: 'none',
        executedBranchData: 'tenant_private_or_state_change',
        executedBranchPolicy: 'restricted_or_bypassed',
        restrictionBasis: 'same_entity_read_restricted',
        requirementBasis: 'executable_production_code',
        effectDataClass: 'metadata',
        readImpact: 'settled_by_wire',
        citedSpans: [],
      },
      'standard',
    )
    assert.ok(prompt.user.includes(prompt.probeJson))
    return { probe, json: prompt.probeJson, shown: JSON.parse(prompt.probeJson) as typeof probe }
  }

  test('is shown the delivery the case file states, and no host id of it', async () => {
    const { intake, sealed, probeId } = await disclosed({}, 'a mail', TO_SUPPLIED)
    assert.ok(intake.kind === 'review')
    const { doc } = intake.case
    const { shown, json } = shownProbe(doc)
    assert.ok(shown.delivery !== 'none')
    assert.deepEqual(shown.delivery, doc.delivery)
    const { probe, plane, link } = shown.delivery
    assert.deepEqual([plane, link], ['smtp', 'cause_only_address'])
    // Its token names the probe's own step, whose bare answer shows none of it.
    assert.equal(shown.timeline.find(step => step.exchangeId === probe)?.slot, 'probe')
    assert.equal(shown.status, 202)
    for (const id of [probeId, sealed[0]!.forkId, sealed[0]!.deliveryId])
      assert.ok(!json.includes(id))

    // A case with no sealed delivery states that there is none, so a claim of one has no support.
    assert.equal(shownProbe({ ...doc, delivery: 'none' }).shown.delivery, 'none')
  })

  test('is told what a delivery proves, and what it leaves unknown', () => {
    const prompt = SPAN_CLAIM_SYSTEM_PROMPT.replace(/\s+/g, ' ')
    for (const rule of [
      'delivery (none when the host witnessed none) is a host-witnessed message',
      'cause_only_address (it went to',
      'cause_only_mint (it carried',
      'not contradicted by a bare response',
      'The rest of its content is not shown, so it is unknown, not absent',
      'entry, or the delivery, as recorded is not contradicted',
    ])
      assert.ok(prompt.includes(rule), rule)
  })
})
