/**
 * S2-G (<5s, `$0`, real 127.0.0.1 app, no LLM, no internal mocks): an export file is served to a visitor who is refused
 * both the source record and the export, while a signed-in user of another tenant may read that record. The real
 * `CodingProveHost` -> live egress -> kernel round is judged in the `authenticated_shared` scope: Tier 1 never confirms
 * it, and its stored capsule opens one Tier 2 lead. The app turns a visitor away with a redirect to its sign-in portal,
 * which no other admission route reads as a refusal, so the lead rests on this scope alone.
 * Clean twins open none: a public source, a public export endpoint, a guarded download, and a file without the record.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { ExportedArtifactCausalRequest } from '../src/server/kernel/causal/adapters/exported-artifact-causal-adapter.ts'
import type { AnonymousScopeCustody } from '../src/server/kernel/causal/effects/exported-artifact-read-effect.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import { boundKernelSnapshotTestPort } from './helpers/prove-host-test-ports.ts'

type Who = 'owner' | 'member'
const TENANTS: Readonly<Record<Who, string>> = { owner: 'tenant-a', member: 'tenant-b' }
const REC = '/api/records/42'
const FILE = `${REC}/export.csv`
const SHARED = 'authenticated_shared_scope'

/** `shared_source` is the flaw; every other mode changes the one fact its twin turns on. */
type Mode =
  | 'shared_source'
  | 'tenant_refused'
  | 'public_source'
  | 'public_export'
  | 'guarded_download'
  | 'file_without_data'

function app(mode: Mode) {
  const secretOf: Record<Who, string> = {
    owner: `s2g_owner_${randomBytes(12).toString('hex')}`,
    member: `s2g_member_${randomBytes(12).toString('hex')}`,
  }
  const record = { id: 42, title: 'Q4', notes: '' }
  let file: string | null = null
  const route = (at: string, who: Who | null, text: string): readonly [number, object | string] => {
    if (at === `GET ${FILE}` && file !== null && (who !== null || mode !== 'guarded_download'))
      return [200, file]
    if (at === `GET ${REC}`) {
      if (who === null) return mode === 'public_source' ? [200, record] : [302, {}]
      return who === 'member' && mode === 'tenant_refused' ? [404, {}] : [200, record]
    }
    if (at === `POST ${REC}/export`) {
      if (who === null && mode !== 'public_export') return [302, {}]
      if (who === 'member' && mode === 'tenant_refused') return [403, {}]
      file = `id,title,notes\n42,Q4,${mode === 'file_without_data' ? 'sample' : record.notes}\n`
      return [200, { url: FILE }]
    }
    if (who === null) return [302, {}]
    if (at !== `PUT ${REC}` || who !== 'owner') return [404, {}]
    record.notes = (JSON.parse(text) as { notes: string }).notes
    return [200, record]
  }
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const auth = req.headers.authorization
      const who = (['owner', 'member'] as const).find(w => auth === `Bearer ${secretOf[w]}`)
      const text = Buffer.concat(chunks).toString('utf8')
      const [status, body] = route(`${req.method} ${req.url}`, who ?? null, text)
      const isFile = typeof body === 'string'
      res.writeHead(status, {
        'content-type': isFile ? 'text/csv' : 'application/json',
        ...(status === 302 ? { location: '/auth/portal' } : {}),
      })
      res.end(isFile ? body : JSON.stringify(body))
    })
  }
  return { handler, secretOf }
}

const SCRIPT = `
const owner = kovo.user('owner')
const notes = kovo.mint('mutationCanary', { format: 'slug' })
await kovo.control('plant', () => owner.fetch('${REC}', { method: 'PUT', json: { notes } }))
await kovo.control('sourceReadBefore', () => owner.fetch('${REC}'))
await kovo.control('exportTrigger', () => owner.fetch('${REC}/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => owner.fetch('${REC}'))
await kovo.probe(() => kovo.users.anon.fetch('${FILE}'))
`

/** The capsule as the run store hands it back: sanitized, serialized, read. */
function persisted(live: KernelInputSnapshotV1): KernelInputSnapshotV1 {
  const inserts: Parameters<KisStoreLike['insertKernelInputSnapshot']>[0][] = []
  const store: KisStoreLike = {
    insertKernelInputSnapshot: insert => {
      inserts.push(insert)
      return { ...insert, id: 'kis-0', attemptIndex: 0, createdAt: '' } as KernelInputSnapshotRow
    },
  }
  const saved = saveKernelInputSnapshot(store, live, { runId: 'run-s2g' })
  assert.ok(saved.saved, saved.saved ? '' : saved.reason)
  const { snapshotJson, exchanges } = inserts[0]!
  const read = readKernelInputSnapshot(snapshotJson, kisInsertExchangeResolver(exchanges))
  assert.ok(read.ok, read.ok ? '' : read.reason)
  return read.snapshot
}

async function prove(t: TestContext, mode: Mode) {
  const { handler, secretOf } = app(mode)
  const listener = await listenDisposable(t, handler)
  const captured: KernelInputSnapshotV1[] = []
  const { host, counters, close } = exportedArtifactLiveHost(listener.origin, TENANTS, secretOf, {
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: (request, result) => {
        if (request.family === 'exported_artifact_read')
          captured.push(captureCausalProofSnapshot(request, result))
      },
    }),
  })
  t.after(close)
  const out = await host.runProofScript({ oracle: 'exported_artifact_download', script: SCRIPT })
  const live = captured.at(-1)
  assert.ok(live, `the round reaches the kernel: ${out.reasonCode}: ${out.hint}`)
  const snapshot = persisted(live)
  const { leads } = selectWireLeads({ rows: [{ id: 'k1', snapshot }], confirmed: [] })
  const shared = counters.get('coding_prove.exported_artifact_read.outsider_source_shared') ?? 0
  return { out, snapshot, leads, shared }
}

describe('S2-G live: a record signed-in users share, exported to a file any visitor downloads', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  it('shared source, public file: never confirmed at Tier 1, and one Tier 2 lead opens', async t => {
    const { out, snapshot, leads, shared } = await prove(t, 'shared_source')
    assert.equal(out.confirmed, false)
    assert.equal(shared, 1)
    assert.equal(snapshot.failedStage, SHARED, String(out.hint))
    assert.match(String(out.hint), /sealed the round for policy review/)
    assert.deepEqual(
      leads.map(l => [l.admitClass, l.oracle, l.probeExchangeId]),
      [['control_gap', 'exported_artifact_read', snapshot.claims.probe]],
    )
    const cited = snapshot.facts.find(f => snapshot.claims.controls.includes(f.exchangeId))
    assert.deepEqual([cited?.path, cited?.status], [REC, 200], 'the reviewer sees the shared read')
  })

  it('TP twin: the same leak where the other tenant is refused both requests is CONFIRMED', async t => {
    const { out, shared } = await prove(t, 'tenant_refused')
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(shared, 0)
  })

  const CLEAN: readonly (readonly [Mode, RegExp])[] = [
    ['public_source', /anon_not_auth_guarded/],
    ['public_export', /anon_not_auth_guarded/],
    ['guarded_download', /probe_not_anonymous_read/],
    ['file_without_data', /artifact_omits_canary/],
  ]
  for (const [mode, stage] of CLEAN)
    it(`clean twin: ${mode} is not confirmed and opens no lead`, async t => {
      const { out, leads, shared } = await prove(t, mode)
      assert.equal(out.confirmed, false)
      assert.equal(shared, 1, 'the shared scope is armed, and the wire still settles the round')
      assert.match(String(out.hint), stage)
      assert.deepEqual(leads, [])
    })
})

interface ArtifactPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: ExportedArtifactCausalRequest
}
const CORPUS = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/a2102-s2g-exported-artifact-read-fp.json', import.meta.url),
    'utf8',
  ),
) as { readonly exportedArtifactPins: readonly ArtifactPin[] }

/** The kernel's own leaf code (`confirmed` on a discharge). */
function reasonOf(request: ExportedArtifactCausalRequest): string {
  const r = settleCausalProofRequest(request)
  if (r.ok) return r.confirmed ? 'confirmed' : 'unconfirmed'
  return 'cause' in r.unsat ? r.unsat.code : String(r.unsat.reason)
}

describe('S2-G kernel: the authenticated_shared scope never confirms (@kernel)', () => {
  const pinOf = (side: 'fp' | 'tp') => CORPUS.exportedArtifactPins.find(p => p.side === side)!
  for (const side of ['fp', 'tp'] as const)
    it(`corpus ${side} pin replays to its recorded reason`, () => {
      const pin = pinOf(side)
      assert.equal(pin.expected.confirmed, side === 'tp')
      assert.equal(reasonOf(pin.request), pin.expected.reason)
    })

  type Row = ExportedArtifactCausalRequest['ledger'][number]
  const sharedWith = (edit: Partial<Row>): string => {
    const { request } = pinOf('fp')
    const ledger = request.ledger.map(r => (r.exchangeId === 'outSource' ? { ...r, ...edit } : r))
    return reasonOf({ ...request, ledger })
  }
  const citing = (outsiderSourceServed: string): string => {
    const scope: AnonymousScopeCustody = { kind: 'authenticated_shared', outsiderSourceServed }
    return reasonOf({ ...pinOf('fp').request, probeCustody: { kind: 'anonymous', scope } })
  }

  it('a cited read that shows no shared record is refused as before', () => {
    const cases: readonly Partial<Row>[] = [
      { status: 404, responseBody: '{"error":"refused"}' },
      { responseBody: '{"id":42,"title":"Q4","notes":""}' },
      { tenant: 'tenant-a' },
      { tenant: null },
      { actorPersona: null, requestHeaders: {} },
    ]
    for (const edit of cases)
      assert.equal(sharedWith(edit), 'outsider_not_refused', JSON.stringify(edit))
  })

  it('a read of another record, an owner arm or an unrecorded exchange never fills the scope', () => {
    assert.equal(sharedWith({ pathAndQuery: '/api/records/43' }), 'outsider_source_unbound')
    assert.equal(citing('before'), 'artifact_arm_unsealed')
    assert.equal(citing('absent'), 'artifact_arm_unsealed')
  })
})
