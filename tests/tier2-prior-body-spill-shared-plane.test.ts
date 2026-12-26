/**
 * A review whose claim sits beside hundreds of recorded state changes: the case file stays far under the model request
 * limit, and every recorded body is still readable whole on the pass's read-only plane, which tells one lead nothing about
 * another. The real run close, reviewer binding, shell, transport and turn driver run here; only the model and the
 * container are stand-ins. A request that is over the limit anyway fails once, under its own name.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { childFailureDisposition } from '../src/server/engine/coding-swarm/worker-failure.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { PoolExhaustedProviderError } from '../src/server/engine/live-turn-exhaustion.ts'
import { reviewFailureOf } from '../src/server/orchestration/review-failure.ts'
import {
  bindLiveAttorney,
  type Tier2AttorneyBinder,
} from '../src/server/orchestration/run-session-judged.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { defaultMaxRequestBytes } from '../src/server/runtime/llm/provider-core-options.ts'
import { WORKER_SHARED_MOUNT_TARGET } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  PRIOR_EXCHANGES_DIRNAME,
  priorExchangeBodiesOf,
} from '../src/server/verify/policy-corroboration/prior-exchange-bodies.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { hostBashSession } from './helpers/host-bash-session.ts'
import { close, modelServer, served } from './helpers/post-loop-close.ts'
import { kx, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const HTML = 'text/html; charset=utf-8'
const PAGES = Array.from({ length: 322 }, (_, i) => {
  const rows = Array.from({ length: 300 }, (_, r) => `<li>Setting ${i}.${r} "saved" &eacute;é</li>`)
  return `<!doctype html><title>Page ${i}</title><ul>\n${rows.join('\n')}\n</ul>`
})
const GRANT = '{"assignee":"member_a"}'
const sha256 = (text: string | Buffer): string => createHash('sha256').update(text).digest('hex')

/** `s` with one state change per page, each naming the probe's actor. */
const withPriors = (s: KernelInputSnapshotV1): KernelInputSnapshotV1 => ({
  ...s,
  facts: [
    ...s.facts,
    ...PAGES.map((page, i) => ({
      ...kx(`owner-grant-${i}`, 100 + i, 'POST', `/settings/pages/${i}`, 'owner_a', 200),
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': HTML },
      requestBody: GRANT,
      responseBody: page,
    })),
  ] as KernelInputSnapshotV1['facts'],
  claims: { ...s.claims, priorRunGrants: PAGES.map((_, i) => `owner-grant-${i}`) },
})

const caseOf = (snapshot: KernelInputSnapshotV1, path: string, seed: number) => {
  const doc = defenseCaseDocOf({
    lead: { method: 'POST', pathTemplate: path },
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed }),
    observedDenials: [],
  })
  return { text: projectDefenseCaseFile(doc), files: priorExchangeBodiesOf(doc.exchanges) }
}

test('322 prior pages become file names in the case file, and nothing recorded is lost', () => {
  assert.ok(Buffer.byteLength(PAGES.join('')) > 4 * 1024 * 1024)
  const { text, files } = caseOf(withPriors(stripped()), ROTATE, 1)
  assert.ok(Buffer.byteLength(text) * 10 < defaultMaxRequestBytes, `${Buffer.byteLength(text)}`)
  assert.deepEqual(new Set(files.map(f => f.text)), new Set(PAGES))
  for (const f of files) assert.equal(f.name, sha256(f.text))

  const guide = '/kovo-shared/prior-exchanges/ holds recorded HTTP bodies whole'
  assert.equal(text.split(guide).length, 2, 'the case file says once how to read them')
  assert.ok(
    !caseOf(stripped(), ROTATE, 1).text.includes(guide),
    'a case that names no file does not',
  )

  const lines = text.split('\n')
  for (const [i, page] of PAGES.entries()) {
    const path = `${WORKER_SHARED_MOUNT_TARGET}/${PRIOR_EXCHANGES_DIRNAME}/${sha256(page)}`
    const at = lines.findIndex(line => line.endsWith(`: file ${path}`))
    const [row, request, response] = lines.slice(at - 2, at + 1)
    assert.match(
      row!,
      /^ {2}step=#(\d+) slot=prior persona=P\d+ config_tenant=T\d+ status=200 exchange=x\1 /,
    )
    assert.ok(row!.endsWith(` seq=${100 + i} POST "/settings/pages/${i}"`), row)
    const sent = `content_type="application/json" bytes=${GRANT.length}: ${JSON.stringify(GRANT)}`
    assert.equal(request, `    request ${sent}`, 'a short body stays in the row')
    const type = `content_type=${JSON.stringify(HTML)} bytes=${Buffer.byteLength(page)}`
    assert.equal(response, `    response ${type}: file ${path}`)
  }
})

test('a cut body says so beside its file, and a claim-cited body stays in the case file', () => {
  const base = withPriors(stripped())
  const cutId = 'owner-grant-0'
  const snapshot = {
    ...base,
    facts: base.facts.map(f => {
      if (f.exchangeId === cutId)
        return { ...f, responseHeaders: { ...f.responseHeaders, 'x-kovo-truncated': '1' } }
      return f.exchangeId === base.claims.before ? { ...f, responseBody: PAGES[1]! } : f
    }),
  }
  const { text } = caseOf(snapshot, ROTATE, 2)
  const cut = text.split('\n').find(line => line.endsWith(sha256(PAGES[0]!)))
  assert.match(cut!, /bytes=\d+ \(cut; only this prefix was recorded\): file /)
  assert.ok(text.includes(`    response: ${JSON.stringify(PAGES[1])}`))
})

test('blindness: two leads name the same files, whatever their case tokens', () => {
  const [one, two] = [
    caseOf(withPriors(stripped()), ROTATE, 3),
    caseOf(onPath(withPriors(stripped()), REVOKE), REVOKE, 4),
  ]
  assert.notEqual(one.text, two.text)
  const named = (c: typeof one) => c.files.map(f => f.name).sort()
  assert.deepEqual(named(one), named(two))
})

test('live close: reviewers read every body whole from the read-only plane, which holds nothing else', async t => {
  const dir = `${WORKER_SHARED_MOUNT_TARGET}/${PRIOR_EXCHANGES_DIRNAME}`
  const command = `cd ${dir} && for f in *; do echo "$f  $f"; done | sha256sum -c --quiet && ls | wc -l`
  assert.ok(ACQUITS.kind === 'submitted')
  const model = await modelServer(t, [
    { text: '', calls: [{ name: 'bash', arguments: { command } }] },
    {
      text: '',
      calls: [
        { name: 'submit_verdict', arguments: ACQUITS.args as object as Record<string, unknown> },
      ],
    },
  ])
  const plane = new Map<string, { readonly text: string; readonly mode: number }>()
  const backend = stubWorkerBackend({
    openSession: async (_id, _signal, options) => {
      assert.ok(options?.sharedDir)
      const files = join(options.sharedDir, PRIOR_EXCHANGES_DIRNAME)
      for (const name of readdirSync(files)) {
        const path = join(files, name)
        plane.set(name, { text: readFileSync(path, 'utf8'), mode: statSync(path).mode & 0o777 })
      }
      return hostBashSession(t, options).session
    },
  })
  const binder: Tier2AttorneyBinder = input =>
    bindLiveAttorney({
      ...input,
      config: { kind: 'run_pool' },
      session: Object.create(input.session, {
        graph: {
          value: Object.create(input.session.graph, {
            backend: { value: backend },
            profiles: { value: [model.profile] },
          }),
        },
      }),
    })
  const s = await closeScan(t)
  s.seal(withPriors(stripped()))
  await close(s, binder)
  const { last } = await served(s)
  assert.deepEqual(
    last.leads.map(row => row.result.kind),
    ['no_violation'],
    JSON.stringify(last.leads.map(row => row.result)),
  )
  assert.equal(model.bodies.length, 2)
  for (const body of model.bodies)
    assert.ok(Buffer.byteLength(body) * 10 < defaultMaxRequestBytes, `${Buffer.byteLength(body)}`)
  const { input } = JSON.parse(model.bodies[1]!) as { input: { type?: string; output?: unknown }[] }
  const [answer] = input.filter(m => m.type === 'function_call_output')
  assert.match(JSON.stringify(answer!.output), /"322\\?n?/, 'every file matched its own hash')

  assert.deepEqual(new Set([...plane.values()].map(f => f.text)), new Set(PAGES))
  for (const [name, file] of plane) {
    assert.equal(name, sha256(file.text))
    assert.equal(file.mode, 0o644, 'only the host writes it')
  }
})

/** The live turn driver over two healthy profiles, asked to send `prompt`. */
async function sendTurn(t: TestContext, prompt: string) {
  const dir = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-request-size-'))
  const storage = openPrimedStore(dir)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const runtime = createSimRuntime(1)
  const provider = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: ['p1', 'p2'].map(id => ({ id, fault: () => undefined })),
    brain: () => ({ kind: 'text', label: 'served', text: 'served' }),
  })
  const { signal } = new AbortController()
  const driver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: provider.seams, secrets: [] },
    ...{ run: storage.run(runId), pool: provider.profiles },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
      ...{ signal, runtime },
    }),
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  const turn = runtime.run(() =>
    driver({
      asset: {
        assetId: 'a',
        title: 'a',
        score: 1,
        routes: [],
        invariants: [],
        signals: [],
      } as never,
      ...{ branchId: 'review', turn: 0, toolNames: ['bash'] },
      messages: [
        { role: 'system', content: 'Review the operation.' },
        { role: 'user', content: prompt },
      ],
    }),
  )
  const error = await turn.then(
    () => null,
    (err: unknown) => err,
  )
  const failovers = storage.eventsAfter(runId, 0).filter(e => e.kind.includes('failover'))
  return { error, sent: provider.requests.length, failovers: failovers.length }
}

test('a request over the size limit fails once, under its own name, on no other profile', async t => {
  assert.deepEqual(await sendTurn(t, 'Case.'), { error: null, sent: 1, failovers: 0 })
  const { error, sent, failovers } = await sendTurn(t, 'x'.repeat(defaultMaxRequestBytes))
  assert.ok(error instanceof PoolExhaustedProviderError, String(error))
  assert.deepEqual(
    [error.kind, error.retryable, error.hard, error.recovery.kind],
    ['request_size_limit', false, false, 'no_cooling_profile'],
  )
  assert.match(error.message, /failed across 1 profile\(s\): .*exceeded Kovo’s size limit/)
  assert.doesNotMatch(error.message, /connection/i)
  assert.deepEqual([sent, failovers], [0, 0])
  assert.equal(reviewFailureOf(error), 'failed_request_size')
  assert.deepEqual(childFailureDisposition(error), { kind: 'unexpected' }, 'never the whole run')
})
