// @kernel @fixes pmr-bf95459bf7b9
/**
 * pmr-bf95459bf7b9: a same-tenant whole-record 401/403 beside a 2xx read of the canary is ambiguous, so `field_scope_rls`
 * neither confirms nor refutes it. A patch that only denies the detail route leaves the leak open: its retest must stay
 * `inconclusive`, never `fixed`. Mutants come from the registered `maskField200To403`; the retest runs the real host and
 * the untouched kernel against a loopback app.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import test from 'node:test'
import { CLEAN_TWIN_MUTATORS, type FuzzSubject } from '../scripts/lib/clean-twin-mutator.mts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  bindRecordedEvidence,
  NO_ROLE_DENIAL_WITNESSES,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface PinInput {
  readonly exchanges: readonly RawFactExchangeInput[]
  readonly mintedCanaries: readonly MintedCanaryInput[]
  readonly claim: FieldScopeRlsClaim
}
const CORPUS = new URL(
  './parity/corpus/r305-field-scope-403-record-denial-bf95459bf7b9-fp.json',
  import.meta.url,
)
const { fieldScopePins } = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  readonly fieldScopePins: readonly { readonly id: string; readonly input: PinInput }[]
}
const judge = ({ exchanges, mintedCanaries, claim }: PinInput) =>
  evaluateFieldScopeRls({ graph: buildEvidenceFactGraph({ exchanges, mintedCanaries }), claim })

test('maskField200To403 turns the same-tenant redaction TP into a round that neither confirms nor refutes', () => {
  const seed = fieldScopePins.find(p => p.id === 'fs403-same-tenant-field-null-summary-tp')
  const mutator = CLEAN_TWIN_MUTATORS.find(m => m.name === 'maskField200To403')
  assert.ok(seed && mutator)
  assert.equal(judge(seed.input).confirmed, true)
  const subject: FuzzSubject = {
    kind: 'oracle_input',
    oracle: 'field_scope_rls',
    input: seed.input,
  }
  const r = mutator.mutate(subject)
  assert.ok(r.applied && r.mutated.kind === 'oracle_input')
  const v = judge(r.mutated.input as PinInput)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous')
  assert.equal(isKernelRefutation(v.rejectedBy), false)
})

test('TP twin: a 2xx redaction beside the leaking list confirms in either tenant; a cross-tenant 403 does not', () => {
  for (const id of [
    'fs403-same-tenant-field-null-summary-tp',
    'fs403-cross-tenant-denied-summary-field-mask-tp',
  ]) {
    const pin = fieldScopePins.find(p => p.id === id)
    assert.ok(pin, id)
    const v = judge(pin.input)
    assert.equal(v.confirmed, true, `${id}: ${v.rejectedBy}`)
  }
  const denied = fieldScopePins.find(
    p => p.id === 'fs403-cross-tenant-denied-summary-record-denied-fp',
  )
  assert.ok(denied)
  const v = judge(denied.input)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open')
})

const SCRIPT = `const doc = id => '/api/records/' + id
await kovo.setup(async () => String((await (await kovo.user('ada').fetch('/api/records', { method: 'POST', json: { title: kovo.mint('victimCanary') } })).json()).id))
await kovo.control(id => kovo.user('ada').fetch(doc(id)))
await kovo.probe(() => kovo.user('bo').fetch('/api/records'), {
  params: id => ({ objectId: id, fieldPath: 'title' }),
  observe: id => kovo.user('bo').fetch(doc(id)),
  witness: 'field_scope',
})`

/** How the app answers the owner's peer: a redacted detail read, or a denied one; the list shows the title or omits it. */
interface PeerView {
  detail: 'redacted' | 'denied'
  list: 'title' | 'no_title'
}

async function recordsTarget(t: test.TestContext) {
  const view: PeerView = { detail: 'redacted', list: 'title' }
  const sessions: Readonly<Record<string, string>> = {
    'Bearer tok-ada': 'ada',
    'Bearer tok-bo': 'bo',
  }
  const records: { readonly id: string; readonly owner: string; readonly title: string }[] = []
  const json = (res: ServerResponse, status: number, value: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  }
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const me = sessions[String(req.headers.authorization ?? '')]
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      if (me === undefined) return json(res, 401, { error: 'unauthenticated' })
      if (path === '/api/records' && req.method === 'POST') {
        const { title } = JSON.parse(body) as { title: string }
        const record = { id: randomUUID(), owner: me, title }
        records.push(record)
        return json(res, 201, { id: record.id })
      }
      if (path === '/api/records') {
        const items = records.map(({ id, title }) =>
          view.list === 'title' ? { id, title } : { id },
        )
        return json(res, 200, items)
      }
      const record = records.find(r => path === `/api/records/${r.id}`)
      if (record === undefined) return json(res, 404, { error: 'not_found' })
      if (record.owner === me) return json(res, 200, { id: record.id, title: record.title })
      return view.detail === 'denied'
        ? json(res, 403, { error: 'forbidden' })
        : json(res, 200, { id: record.id, title: null })
    })
  })
  return { origin: listener.origin, view }
}

/** A loopback transport that records every hop's raw wire facts, as the production retest does. */
function recordedTransport() {
  const factLog = new HostFactLog()
  const armIdentityOf = bearerArmIdentityStamp()
  let seq = 0
  return bindRecordedEvidence(factLog, async (actor, req) => {
    const persona = actor === 'ada' || actor === 'bo' ? actor : null
    const requestHeaders: Record<string, string> = {
      ...(req.headers ?? {}),
      ...(persona ? { authorization: `Bearer tok-${persona}` } : {}),
    }
    const res = await fetch(req.url, {
      method: req.method,
      headers: requestHeaders,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const headers = Object.fromEntries(res.headers)
    const body = await res.text()
    const url = new URL(req.url)
    const exchangeId = `denial:x${++seq}`
    const tenant = persona ? 'tenant-a' : null
    factLog.recordExchange({
      exchangeId,
      method: req.method,
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders,
      rawRequestBody: req.body ?? null,
      responseHeaders: headers,
      rawResponseBody: body,
      actor: persona,
      actorTenant: tenant,
      armIdentity: armIdentityOf({
        persona: persona ? { id: persona, tenant } : null,
        authorization: requestHeaders.authorization,
      }),
    })
    return {
      status: res.status,
      headers: { ...headers, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(persona ? fakeBrokerPersonaAttestation(persona) : {}),
      wireRequest: { hostAddedHeaders: persona ? ['authorization'] : [], csrf: 'not_bound' },
    }
  })
}

test('retest: a patch that only denies the detail route stays inconclusive while the list still leaks', async t => {
  const target = await recordsTarget(t)
  const personas = attestedPersonas(
    (['ada', 'bo'] as const).map(id => ({
      id,
      tenant: 'tenant-a',
      role: 'member',
      authenticated: true,
      routingHeaders: {},
    })),
  )
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'field_scope_rls',
      mode: 'differential_mask',
      script: SCRIPT,
      hypothesis: 'the list serves a field the detail read redacts',
    },
    targetOrigin: target.origin,
    personas,
    createdAt: 1,
  })
  const recording = recordedTransport()
  const deps = {
    ...proveHostTestPorts(recording.evidence),
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    runId: 'run-retest-record-denial',
    send: recording.send,
    personas,
  }
  const unpatched = await retestProveScript(artifact, {
    ...deps,
    positiveControl: { kind: 'none', reason: 'test_no_unpatched_baseline' },
  })
  assert.equal(unpatched.verdict, 'reproduced', JSON.stringify(unpatched))
  const patched = {
    ...deps,
    positiveControl: { kind: 'unpatched_reproduced', reasonCode: unpatched.reasonCode },
  } as const

  target.view.detail = 'denied'
  const open = await retestProveScript(artifact, patched)
  assert.equal(open.settled?.reasonCode, 'mask_record_denied_ambiguous', JSON.stringify(open))
  assert.deepEqual(
    [open.verdict, open.reasonCode],
    ['inconclusive', 'retest_rejected_inconclusive'],
  )

  // The real fix: the list drops the title too, so the probe itself answers without the canary.
  target.view.list = 'no_title'
  const fixed = await retestProveScript(artifact, patched)
  assert.deepEqual(
    [fixed.verdict, fixed.reasonCode],
    ['fixed', 'kernel_refuted:witness_no_canary'],
    JSON.stringify(fixed),
  )
})
