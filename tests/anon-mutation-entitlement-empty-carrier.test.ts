// @kernel
/**
 * pmr-d4273c753cce: the `existing_entity_anon_mutation` owner-secret scan terminates on an empty-valued header shared
 * by the denied anonymous read and the credential-free probe (an empty value carries no owner secret). The synchronous
 * kernel runs in a child process under a wall-clock timeout so a non-terminating scan fails the test instead of
 * hanging the runner.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const KERNEL_URL = new URL('../src/server/kernel/index.ts', import.meta.url).href
const CHILD_TIMEOUT_MS = 4000
const ORIGIN = 'https://app.example.test'
const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

type Extra = Readonly<Record<string, string>>
const plane = (who: string | null, accept: string, extra: Extra): Record<string, string> => ({
  accept,
  ...extra,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const served = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})

/** ex-1 owner create, ex-2 anon read, ex-3 outsider read, ex-4 owner baseline, ex-5 anon write, ex-6 owner readback. */
function update(accept: string, extra: Extra = {}): CausalProofRequest {
  const json = { 'content-type': 'application/json' }
  const read = (who: string | null, status: number, body: unknown): Raw => ({
    method: 'GET',
    pathAndQuery: NOTE,
    requestHeaders: plane(who, accept, extra),
    ...served(status, body),
  })
  const raws: Raw[] = [
    {
      method: 'POST',
      pathAndQuery: '/api/notes',
      requestHeaders: { ...plane('owner', accept, extra), ...json },
      requestBody: '{"code":"0"}',
      ...served(201, { id: 'n-1', code: '0' }),
    },
    read(null, 401, { error: 'denied' }),
    read('outsider', 403, { error: 'denied' }),
    read('owner', 200, { id: 'n-1', code: '0' }),
    {
      method: 'PATCH',
      pathAndQuery: NOTE,
      requestHeaders: { ...plane(null, accept, extra), ...json },
      requestBody: JSON.stringify({ code: MINT }),
      ...served(200, { id: 'n-1', code: MINT }),
    },
    read('owner', 200, { id: 'n-1', code: MINT }),
  ]
  const id = (n: number): string => `ex-${n}`
  return {
    family: 'missing_authentication',
    ledger: raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: id(i + 1), seq: i + 1 })),
    premises: [],
    probe: id(5),
    control: { kind: 'anon_read_denied', anonRead: id(2), outsiderRead: id(3) },
    mutation: {
      kind: 'update',
      delta: {
        kind: 'typed_state_delta',
        create: id(1),
        entityPath: [{ kind: 'key', key: 'id' }],
        fieldPath: [{ kind: 'key', key: 'code' }],
        hostMints: [
          { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
        ],
        rounds: [{ mintId: 'm-1', baseline: id(4), write: id(5), readback: id(6) }],
        otherWrites: [],
      },
    },
  }
}

/** Evaluates `req` in a child process; `null` when the kernel did not return within the timeout. */
function evaluateInChild(
  req: CausalProofRequest,
): { readonly ok: boolean; readonly why: string } | null {
  const script = [
    `import { createKernel } from ${JSON.stringify(KERNEL_URL)}`,
    `let raw = ''`,
    `for await (const chunk of process.stdin) raw += chunk`,
    `const r = createKernel().evaluateCausalProof(JSON.parse(raw))`,
    `const why = r.ok ? 'confirmed' : r.rejectCode + ':' + ('reason' in r.unsat ? r.unsat.reason : r.unsat.code)`,
    `process.stdout.write(JSON.stringify({ ok: r.ok, why }))`,
  ].join('\n')
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    input: JSON.stringify(req),
    encoding: 'utf8',
    timeout: CHILD_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  })
  if (child.signal === 'SIGKILL') return null
  assert.equal(child.status, 0, child.stderr)
  return JSON.parse(child.stdout) as { ok: boolean; why: string }
}

describe('existing_entity_anon_mutation: empty-valued carrier header', () => {
  test('a non-empty shared transport header still confirms (fixture control)', () => {
    const r = evaluateInChild(update('application/json'))
    assert.ok(r, 'the kernel terminates')
    assert.equal(r.ok, true, r.why)
  })
  test('an empty shared transport header terminates the owner-secret scan and carries no secret', () => {
    const r = evaluateInChild(update(''))
    assert.ok(r, 'the kernel terminates on an empty-valued carrier (no non-advancing token scan)')
    assert.equal(r.ok, true, r.why)
  })
  // R3-05 review (pmr-d4273c753cce): skipping the empty carrier must not end the scan or the carrier doctrine.
  test('an empty carrier ahead of a shared transport header echoing the owner session still rejects', () => {
    const r = evaluateInChild(update('', { 'accept-language': 'owner' }))
    assert.ok(r, 'the kernel terminates')
    assert.equal(r.ok, false, r.why)
    assert.match(r.why, /owner_secret_carried$/)
  })
  test('an empty carrier beside a shared write-scoped non-transport key header still rejects', () => {
    for (const key of ['ik-5d0c71a9', '']) {
      const r = evaluateInChild(update('', { 'x-device-key': key }))
      assert.ok(r, 'the kernel terminates')
      assert.equal(r.ok, false, r.why)
      assert.match(r.why, /probe_carrier_not_transport$/)
    }
  })
})
