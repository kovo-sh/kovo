/**
 * An input-validation patch (`400` / `422` on the mutated input, the benign baseline still served) retests `fixed`: the
 * kernel rejects its round `true_arm_error`. A target that never decided the mutated input stays `inconclusive`: a
 * `5xx`, a `429`, an endpoint that refuses its own baseline too, and a filter that blocks only tautologies.
 *
 * Real loopback `127.0.0.1` target, real prove host and kernel, no mocks. Synthetic fixture (`app-a`).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { after, before, test } from 'node:test'
import {
  buildPersistedProveArtifact,
  type ProveArtifactQueryEvidence,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  retestProveScript,
  type RetestPositiveControl,
} from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' })
  for (const [role, v] of [['baseline', bp.base], ['trueArm', bp.trueArm], ['falseArm', bp.falseArm]] as const)
    await kovo.control(role, () => kovo.user('anonymous').fetch('/rows', { query: { id: v } }))
`

/** The status the app answers one `id` with; `200` runs the interpolated (vulnerable) filter. */
type App = (id: string, predicate: 'none' | 'true' | 'false') => number
const VULNERABLE: App = () => 200
const mutatedAnswers =
  (status: number): App =>
  (_id, predicate) =>
    predicate === 'none' ? 200 : status

let app: App = VULNERABLE
/** The `id` is a bound parameter: any mutated value matches no row. */
let bound = false
const server = createServer((req, res) => {
  const id = new URL(req.url ?? '/', 'http://127.0.0.1').searchParams.get('id') ?? ''
  const eq = /(\d+)\s*=\s*(\d+)/.exec(id)
  const predicate = id === '1' ? 'none' : eq && eq[1] !== eq[2] ? 'false' : 'true'
  const status = app(id, predicate)
  res.writeHead(status, { 'content-type': 'application/json' })
  const rows =
    predicate === 'false' || (bound && predicate !== 'none')
      ? []
      : [{ id: 1, label: 'alpha-record' }]
  res.end(JSON.stringify(status === 200 ? { rows } : { error: 'refused' }))
})
let origin = ''
before(async () => {
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const address = server.address()
  assert.ok(address !== null && typeof address === 'object')
  origin = `http://127.0.0.1:${address.port}`
})
after(async () => {
  const closed = new Promise<void>(done => server.close(() => done()))
  server.closeAllConnections()
  await closed
})

let runs = 0
async function retest(
  patched: App,
  positiveControl: RetestPositiveControl = { kind: 'none', reason: 'test_no_unpatched_baseline' },
  queryEvidence: ProveArtifactQueryEvidence = 'wire_windows',
  script: string = SCRIPT,
) {
  app = patched
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      script,
      hypothesis: 'the filter evaluates an embedded predicate',
    },
    targetOrigin: origin,
    personas: [],
    createdAt: 0,
    // `wire_windows`: what a confirmation judged by its response windows persists.
    receipt: { round1: { queryEvidence }, round2: { queryEvidence } },
  })
  const { verdict, reasonCode, settled } = await retestProveScript(artifact, {
    ...proveHostTestPorts(),
    runId: `run-input-validation-${++runs}`,
    send: async (_persona, r, signal) => {
      const res = await fetch(r.url, { method: r.method, headers: r.headers, body: r.body, signal })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    personas: [],
    positiveControl,
  })
  return { verdict, reasonCode, kernel: settled?.reasonCode }
}

test('the unpatched filter reproduces', async () => {
  assert.equal((await retest(VULNERABLE)).verdict, 'reproduced')
})

for (const status of [400, 422])
  test(`a ${status} input-validation patch retests fixed, with or without a positive control`, async () => {
    const fixed = {
      verdict: 'fixed',
      reasonCode: 'kernel_refuted:true_arm_error',
      kernel: 'true_arm_error',
    }
    const patched = mutatedAnswers(status)
    assert.deepEqual(await retest(patched), fixed)
    const control = {
      kind: 'unpatched_reproduced',
      reasonCode: 'prove_script_reproduced',
    } as const
    assert.deepEqual(await retest(patched, control, 'statement_journal'), fixed)
  })

test('a 500 on the mutated input is inconclusive', async () => {
  const control = { kind: 'unpatched_reproduced', reasonCode: 'prove_script_reproduced' } as const
  assert.deepEqual(await retest(mutatedAnswers(500), control), {
    verdict: 'inconclusive',
    reasonCode: 'retest_mutated_input_undecided',
    kernel: 'true_arm_error',
  })
})

test('a 429 on the mutated input is inconclusive', async () => {
  assert.equal((await retest(mutatedAnswers(429))).verdict, 'inconclusive')
})

test('an endpoint that refuses its benign baseline too is inconclusive', async () => {
  for (const status of [400, 422]) {
    const broken = await retest(() => status)
    assert.equal(broken.verdict, 'inconclusive', JSON.stringify(broken))
  }
})

test('a filter that refuses only the true predicate still evaluates input: inconclusive', async () => {
  assert.deepEqual(await retest((_id, predicate) => (predicate === 'true' ? 400 : 200)), {
    verdict: 'inconclusive',
    reasonCode: 'retest_mutated_input_undecided',
    kernel: 'true_arm_error',
  })
})

test('a quote-refusing patch whose numeric style is served as an inert literal is fixed', async () => {
  // The recorded quoted frame is refused; the host's untried numeric frame reaches a bound parameter and matches nothing.
  const quoted = SCRIPT.replace("style: 'numeric'", "style: 'single_quote'")
  assert.notEqual(quoted, SCRIPT)
  const inert: App = id => (id.includes("'") ? 400 : 200)
  bound = true
  try {
    assert.equal((await retest(inert, undefined, undefined, quoted)).verdict, 'fixed')
  } finally {
    bound = false
  }
})

test('one 500 among refused arms is inconclusive, wherever it lands', async () => {
  for (const failing of [1, 3, 6]) {
    let mutated = 0
    const flaky: App = (_id, predicate) =>
      predicate === 'none' ? 200 : ++mutated === failing ? 500 : 400
    const out = await retest(flaky)
    assert.ok(mutated >= failing)
    assert.equal(out.verdict, 'inconclusive', `arm ${failing}: ${JSON.stringify(out)}`)
  }
})
