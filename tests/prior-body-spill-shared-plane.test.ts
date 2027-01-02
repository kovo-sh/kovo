/**
 * A review whose claim sits beside hundreds of recorded state changes: the case file stays far under the model request
 * limit, and every recorded body is still readable whole on the pass's read-only plane, which tells one lead nothing about
 * another. The real run close, reviewer binding, shell, transport and turn driver run here; only the model and the
 * container are stand-ins. A request that is over the limit anyway fails once, under its own name.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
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
  type DefenseCaseDoc,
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
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { isErr } from '../src/server/core/fx/result.ts'
import { providerFailureOf } from './helpers/served-turn.ts'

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

const docOf = (snapshot: KernelInputSnapshotV1, path: string, seed: number): DefenseCaseDoc =>
  defenseCaseDocOf({
    lead: { method: 'POST', pathTemplate: path },
    snapshot,
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed }),
    observedDenials: [],
  })
const shownOf = (doc: DefenseCaseDoc) => ({
  text: projectDefenseCaseFile(doc),
  files: priorExchangeBodiesOf(doc),
})
const caseOf = (snapshot: KernelInputSnapshotV1, path: string, seed: number) =>
  shownOf(docOf(snapshot, path, seed))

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

/** `s` with `bodies` as further recorded reads of the claim: cited controls, or the rest of its transcript. */
const withReads = (
  s: KernelInputSnapshotV1,
  cited: 'controls' | 'transcript',
  bodies: readonly string[],
): KernelInputSnapshotV1 => {
  const ids = bodies.map((_, i) => `read-${i}`)
  return {
    ...s,
    facts: [
      ...s.facts,
      ...bodies.map((responseBody, i) => ({
        ...kx(ids[i]!, 500 + i, 'GET', `/reads/${i}`, 'owner_a', 200),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody,
      })),
    ] as KernelInputSnapshotV1['facts'],
    claims: { ...s.claims, [cited]: [...(s.claims[cited] ?? []), ...ids] },
  }
}

/** `s` whose probe was answered `body`. */
const probeAnswered = (s: KernelInputSnapshotV1, body: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f =>
    f.exchangeId === s.claims.probe
      ? { ...f, responseHeaders: { 'content-type': HTML }, responseBody: body }
      : f,
  ),
})

const jsonBodyOf = (i: number, bytes: number): string =>
  JSON.stringify({ id: i, note: 'n'.repeat(bytes) })
const KIB = 1024

/** Every file the case file names is published, and every published one is named. */
const assertNamesItsFiles = ({ text, files }: ReturnType<typeof shownOf>): void => {
  const named = [...text.matchAll(/: file \/kovo-shared\/prior-exchanges\/([0-9a-f]{64})$/gm)]
  assert.deepEqual(new Set(named.map(m => m[1])), new Set(files.map(f => f.name)))
  for (const f of files) assert.equal(f.name, sha256(f.text))
}

test('a 3 MiB probe answer is one whole file, and its row names it', () => {
  const page = `<!doctype html>${'<p>"é"</p>\n'.repeat((3 * KIB * KIB) / 11)}`
  assert.ok(Buffer.byteLength(page) >= 3 * KIB * KIB)
  const shown = caseOf(probeAnswered(stripped(), page), ROTATE, 5)
  assertNamesItsFiles(shown)
  assert.deepEqual(
    shown.files.map(f => f.text),
    [page],
  )
  const lines = shown.text.split('\n')
  const at = lines.findIndex(line => line.includes(' slot=probe '))
  const type = `content_type=${JSON.stringify(HTML)} bytes=${Buffer.byteLength(page)}`
  assert.equal(
    lines[at + 2],
    `    response ${type}: file /kovo-shared/prior-exchanges/${sha256(page)}`,
  )
  const small = caseOf(stripped(), ROTATE, 5)
  assert.ok(shown.text.length < small.text.length + KIB, 'the body left the case file')
})

test('200 transcript bodies of 12 KiB are all files', () => {
  const bodies = Array.from({ length: 200 }, (_, i) => jsonBodyOf(i, 12 * KIB))
  const shown = caseOf(withReads(stripped(), 'transcript', bodies), ROTATE, 6)
  assert.equal(shown.text.match(/ slot=other .*\n.*\n {4}response content_type=/g)?.length, 200)
  assertNamesItsFiles(shown)
  const held = new Set(shown.files.map(f => f.text))
  for (const body of bodies) assert.ok(held.has(body))
  assert.ok(!shown.text.includes('n'.repeat(KIB)))
})

test('cited bodies that are too big together are files, the same ones in any row order', () => {
  const bodies = Array.from({ length: 50 }, (_, i) => jsonBodyOf(i, 12 * KIB))
  const probed = jsonBodyOf(-1, 12 * KIB)
  const snapshot = probeAnswered(withReads(stripped(), 'controls', bodies), probed)
  const doc = docOf(snapshot, ROTATE, 7)
  const { exchanges } = doc
  const orders = [
    doc,
    { ...doc, exchanges: exchanges.toReversed() },
    { ...doc, exchanges: exchanges.toSorted((a, b) => a.step - b.step) },
    ...exchanges.map((_, i) => ({
      ...doc,
      exchanges: [...exchanges.slice(i), ...exchanges.slice(0, i)],
    })),
    docOf(snapshot, ROTATE, 8),
  ]
  for (const order of orders) {
    const shown = shownOf(order)
    assertNamesItsFiles(shown)
    assert.deepEqual(new Set(shown.files.map(f => f.text)), new Set(bodies))
    assert.ok(shown.text.includes(`    response: ${JSON.stringify(probed)}`), 'the probe stays')
  }
})

test('ordinary cited bodies stay in their rows, and a binary probe answer keeps its note', () => {
  const [probed, control] = [jsonBodyOf(1, 12 * KIB), jsonBodyOf(2, 12 * KIB)]
  const snapshot = probeAnswered(withReads(stripped(), 'controls', [control]), probed)
  const doc = docOf(snapshot, ROTATE, 9)
  const { text, files } = shownOf(doc)
  assert.deepEqual(files, [])
  for (const { slot, request, response } of doc.exchanges)
    for (const [side, body] of Object.entries({ request, response }))
      if (slot !== 'other' && body.kind === 'full')
        assert.ok(text.includes(`    ${side}: ${JSON.stringify(body.text)}`), slot)
  assert.ok(text.includes(JSON.stringify(probed)) && text.includes(JSON.stringify(control)))

  const sent = jsonBodyOf(3, 20 * KIB)
  const binary = shownOf({
    ...doc,
    exchanges: doc.exchanges.map(r =>
      r.slot === 'probe'
        ? {
            ...r,
            request: { kind: 'full', text: sent },
            response: { kind: 'binary', plantedValue: 'counterparty_verified' },
          }
        : r,
    ),
  })
  assertNamesItsFiles(binary)
  assert.deepEqual(
    binary.files.map(f => f.text),
    [sent],
  )
  assert.match(
    binary.text,
    /^ {4}response: \(binary; its bytes are not shown; the harness found in them a value it planted/m,
  )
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
  const hashed =
    `const { createHash } = require("node:crypto"), names = fs.readdirSync("."); ` +
    `for (const f of names) if (createHash("sha256").update(fs.readFileSync(f)).digest("hex") !== f) throw f; ` +
    `console.log(names.length)`
  const command = `cd ${dir} && node -e '${hashed}'`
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
  const dir = storeScratchDir('kovo-request-size-')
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
  const result = await turn
  const error = isErr(result) ? await providerFailureOf(result) : null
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
