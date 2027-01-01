/**
 * A lead naming the `name` input of `GET /files` for `file_boundary`, then a kernel-confirmed proof through that same
 * input, over the real path: 127.0.0.1 file app <- broker -> host fact log -> seam kernel port -> receipt plane ->
 * `SwarmBoard`. The host-minted sentinel path is recorded in exactly one request slot (`name`), so the proof should
 * settle the lead and stop a sibling attempt on it. Guards: an app that refuses out-of-root names confirms and settles
 * nothing, and a proof through `name` never settles a lead on another input of the operation.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import {
  confirmedSubjectOf,
  settledOracleOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import {
  agenticConfirmationOf,
  SharedReceiptCapsules,
} from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { AttemptGroupForks } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { attestedPersonas } from './helpers/prove-host-test-ports.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import {
  loopbackBrokerSend,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ROUTE = 'GET /files'
const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'tenant-a', role: 'member', token: 'sess-alice-0c7e5a91f3' },
]

/** `GET /files?name=&theme=`: reads a file under a web root; only the clean twin refuses a name resolving outside it. */
function filesApp(t: TestContext, twin: 'vulnerable' | 'clean') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-input-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const webRoot = join(dir, 'public')
  mkdirSync(webRoot)
  writeFileSync(join(webRoot, 'report.txt'), 'quarterly-report\n')
  writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')
  const route = ({ url }: FixtureRequest): FixtureReply => {
    const target = resolve(webRoot, url.searchParams.get('name') ?? '')
    if (twin === 'clean' && !target.startsWith(`${webRoot}${sep}`))
      return [400, { error: 'path_outside_root' }]
    try {
      return [200, { content: readFileSync(target, 'utf8'), theme: 'light' }]
    } catch {
      return [404, { error: 'not_found' }]
    }
  }
  return { webRoot, route }
}

const SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
  const read = name => kovo.user('alice').fetch('/files?theme=light&name=' + encodeURIComponent(name))
  await kovo.control('baseline', () => read('report.txt'))
  await kovo.control('benignControl', () => read('notes.txt'))
  await kovo.control('variant', () => read(kovo.args.relPrefix + s.path))
`

/** One lead on `param`, a sibling attempt running on it, then one worker proof through `name`, boarded as the worker loop does. */
async function proveBesideLead(t: TestContext, twin: 'vulnerable' | 'clean', param: string) {
  const app = filesApp(t, twin)
  const origin = await startJsonFixture(t, PERSONAS, app.route)
  const factLog = createHostFactLog()
  const capsules = new SharedReceiptCapsules({ runId: 'run-1', secrets: () => [], count: () => {} })
  t.after(() => capsules.dispose())
  const { board } = factBoundBoard()
  board.bindReceiptPlane(capsules)
  let persisted = 0
  const sink = {
    confirm: () => ({ findingId: `finding-${++persisted}`, created: true }),
    confirmedPersisted: 0,
  }
  const unavailable = <const R extends string>(reason: R) =>
    ({ kind: 'unavailable', reason }) as const
  const kernel = createSeamKernelPort(
    {
      runId: 'run-1',
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: unavailable('no_lab_target'),
        v9DbSnapshot: unavailable('no_lab_db'),
        v9PlaneCaptures: unavailable('no_lab_ext'),
        v9StatementJournal: unavailable('test_no_lab_db'),
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: unavailable('no_lab_fork'),
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture_web_root' },
        onEvent: () => {},
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      counters: new Map(),
      bump: () => {},
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    attestedPersonas(
      PERSONAS.map(p => ({
        ...{ id: p.handle, tenant: p.tenant, role: p.role },
        ...{ authenticated: true, routingHeaders: {} },
      })),
    ),
  )

  const anchor = { origin: null, route: parseVariantOperationKey(ROUTE), oracle: 'file_boundary' }
  const named = { kind: 'param', name: param, location: 'query' } as const
  const { event: lead } = board.postLead(
    ...(['w1', 'src', 'joins the raw value onto the web root'] as const),
    ...([{ kind: 'model_authored' }, anchor, null, null, named] as const),
  )
  assert.ok(lead.kind === 'note' && lead.audience === 'lead')
  const cancelled: string[] = []
  const forks = new AttemptGroupForks(() => {})
  for (const id of ['w2', 'w3'])
    forks.join('g1', id, {
      isSettledBy: c => board.leads.isSettledBy(lead, c),
      cancel: () => void cancelled.push(id),
    })

  const out = await kernel.runProofScript({
    ...{ oracle: 'file_boundary', mode: 'out_of_root_read', script: SCRIPT },
    args: { webRoot: app.webRoot, relPrefix: relative(app.webRoot, '/') },
  })
  if (out.confirmed && out.receiptId) {
    const oracle = settledOracleOf('file_boundary', out)
    const settles = settledOracleRefsOf(oracle, 'out_of_root_read', out)
    const subject = confirmedSubjectOf(out, undefined)
    const proof = { oracle, settles, subject, origin: null, receiptId: out.receiptId }
    const event = board.markConfirmed(agenticConfirmationOf(board, 'w3', proof, SCRIPT))
    assert.ok(event?.kind === 'confirmed')
    assert.equal(event.operationKey, ROUTE)
    forks.onConfirmed(event)
  }
  // The recorded request slots that carried the host-minted sentinel path.
  const slots = factLog
    .orderedExchanges()
    .flatMap(f => [...new URL(f.pathAndQuery, origin).searchParams])
    .filter(([, value]) => value.includes('secret-'))
    .map(([name]) => name)
  const lead0 = board.leads.rows()[0]!.state.kind
  return { out, persisted, slots: [...new Set(slots)], lead: lead0, cancelled }
}

test('a proof through the input a file_boundary lead names settles it and stops its sibling attempt', async t => {
  const r = await proveBesideLead(t, 'vulnerable', 'name')
  assert.equal(r.out.confirmed, true, JSON.stringify(r.out))
  assert.deepEqual(r.slots, ['name'], 'the wire singles out the proved input')
  assert.deepEqual(
    { lead: r.lead, cancelled: r.cancelled },
    { lead: 'settled_confirmed', cancelled: ['w2'] },
  )
})

test('clean twin: an app that refuses out-of-root names confirms nothing and the lead stays open', async t => {
  const r = await proveBesideLead(t, 'clean', 'name')
  assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
  assert.equal(r.out.reasonCode, 'variant_not_2xx')
  assert.deepEqual([r.persisted, r.lead, r.cancelled], [0, 'open', []])
})

test('a proof through name leaves a lead on another input of the operation open', async t => {
  const r = await proveBesideLead(t, 'vulnerable', 'theme')
  assert.equal(r.out.confirmed, true, JSON.stringify(r.out))
  assert.deepEqual([r.lead, r.cancelled], ['open', []])
})
