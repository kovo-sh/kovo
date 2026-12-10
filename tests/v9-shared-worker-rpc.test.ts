/**
 * V9-A6 — unified shared host↔worker RPC contract (`worker/rpc-contract.ts` ≡ `src/shared/worker-rpc.ts`).
 *
 * Fast (<5s), hermetic, deterministic guards:
 *   1. Single source of truth: byte-identical CANONICAL block, identical runtime exports + behavior, zero imports
 *      (no `node:*`, no cross-layer), zero dynamic RegExp, LOC ceilings.
 *   2. `normalizeHmacSignArgs` / `normalizeHashArgs` (the host crypto handlers' single runtime authority): every handle +
 *      payload alias, sealed `{ handle }` objects (never guessed beyond `handle`), literalKey key source, alg/encoding
 *      defaults + rejection, crisp missing-handle / missing-payload diagnostics; the host runs them (no drifted copy).
 *   3. Typed shapes: `race.burst` wire result types, `CompositeReceiptStep`, `CompositeCausalEdge`,
 *      `WorkerRpcAction` discriminated union + wire-op map (pinned to SDK call sites and host dispatchers).
 *   4. The worker SDK consumes the contract TYPE-ONLY and still executes standalone when staged alone in a temp dir.
 *   5. Live SDK ↔ contract alias parity for `ctx.hmac_sign` / `ctx.hash` against a mock RPC host.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import * as workerContract from '../worker/rpc-contract.ts'
import * as sharedContract from '../src/shared/worker-rpc.ts'
import type {
  CompositeCausalEdge, CompositeCausalEdgeKind, CompositeReceiptStep, RaceBurstWireExchange, RaceBurstWireResponse,
  WorkerRpcAction, WorkerRpcActionOf, WorkerRpcOp, WorkerRpcResult, RpcEnvelope, AsyncAwaitResult,
} from '../src/shared/worker-rpc.ts'
import type { HmacSignInput as SdkHmacSignInput, RaceBurstWireExchange as SdkRaceBurstWireExchange } from '../worker/rpc-contract.ts'
import { KovoSdkPreflightError, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import type { CausalEdgeInput, HopReceiptInput, HmacSignInput } from '../worker/kovo_verify/kovo_verify.ts'
import { withEnv } from './helpers/with-env.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const WORKER_CONTRACT = join(REPO_ROOT, 'worker/rpc-contract.ts')
const SHARED_CONTRACT = join(REPO_ROOT, 'src/shared/worker-rpc.ts')
const SDK_TS = join(REPO_ROOT, 'worker/kovo_verify/kovo_verify.ts')
const BEGIN = '// BEGIN CANONICAL WORKER-RPC CONTRACT'
const END = '// END CANONICAL WORKER-RPC CONTRACT'
const read = (p: string) => readFileSync(p, 'utf8')
const loc = (text: string) => text.trimEnd().split('\n').length
const canonicalBlock = (text: string): string => {
  const b = text.indexOf(BEGIN), e = text.indexOf(END)
  assert.ok(b >= 0 && e > b && text.indexOf(BEGIN, b + 1) < 0 && text.indexOf(END, e + 1) < 0, 'exactly one canonical BEGIN/END marker pair')
  return text.slice(b, e + END.length)
}
/** Every module specifier referenced by import/export-from/dynamic import/require, plus whether the clause is type-only. */
function moduleRefs(path: string): Array<{ spec: string; typeOnly: boolean }> {
  const sf = ts.createSourceFile(path, read(path), ts.ScriptTarget.Latest, true)
  const out: Array<{ spec: string; typeOnly: boolean }> = []
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) out.push({ spec: n.moduleSpecifier.text, typeOnly: Boolean(n.importClause?.isTypeOnly) })
    else if (ts.isExportDeclaration(n) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) out.push({ spec: n.moduleSpecifier.text, typeOnly: n.isTypeOnly })
    else if (ts.isCallExpression(n) && (n.expression.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(n.expression) && n.expression.text === 'require')) && n.arguments[0] && ts.isStringLiteral(n.arguments[0])) out.push({ spec: n.arguments[0].text, typeOnly: false })
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}
const outcome = (fn: () => unknown): unknown => { try { return { ok: fn() } } catch (err) { return { error: err instanceof Error ? `${err.name}: ${err.message}` : String(err) } } }
const errorOf = (fn: () => unknown): string => { const o = outcome(fn) as { error?: string }; assert.ok(o.error, 'expected a throw'); return o.error }

// ---------------------------------------------------------------------------
// 1. Single source of truth
// ---------------------------------------------------------------------------
test('canonical contract block is byte-identical across worker/rpc-contract.ts and src/shared/worker-rpc.ts', () => {
  const w = read(WORKER_CONTRACT), s = read(SHARED_CONTRACT)
  assert.equal(canonicalBlock(w), canonicalBlock(s), 'canonical block drifted — edit both copies together')
  // Outside the canonical block only the header comment may differ (no code may hide outside the markers).
  for (const text of [w, s]) {
    const outside = text.slice(0, text.indexOf(BEGIN)) + text.slice(text.indexOf(END) + END.length)
    const code = outside.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').trim()
    assert.equal(code, '', 'no code outside the canonical markers')
  }
  assert.deepEqual(Object.keys(workerContract).sort(), Object.keys(sharedContract).sort(), 'identical exported runtime symbols')
  for (const key of Object.keys(workerContract)) {
    const a = (workerContract as Record<string, unknown>)[key], b = (sharedContract as Record<string, unknown>)[key]
    assert.equal(typeof a, typeof b, key)
    if (typeof a === 'function') assert.equal(String(a), String(b), `${key} implementation`)
    else assert.deepEqual(a instanceof Set ? [...a] : a, b instanceof Set ? [...b as Set<unknown>] : b, key)
  }
})

test('contract files: zero imports (no node:*, no cross-layer), zero dynamic RegExp, LOC ceilings', () => {
  for (const p of [WORKER_CONTRACT, SHARED_CONTRACT]) {
    assert.deepEqual(moduleRefs(p), [], `${p} must have zero imports/exports-from (zero deps, no node:*, no worker<->src edge)`)
    assert.equal(read(p).includes('new RegExp('), false, `${p} must not build dynamic RegExp`)
    assert.ok(loc(read(p)) <= 650, `${p} is ${loc(read(p))} LOC (must be <= 650)`)
  }
  // 675 (was 650): deleting SDK guessing (race-setup promotion, capability/role/edge-kind alias tables) edited packed
  // legacy lines, and the changed-line <=140-char gate (scripts/check-oxfmt-changed.mjs) forces those to be unpacked.
  // 735 (was 675), SDK S3a: structured KovoRpcError, type-checked HTTP option detection (GraphQL `{ query }` bodies),
  // fail-closed unknown-primitive / retired-regex preflight; the same gate unpacked every edited legacy line.
  // 736 (was 735): the text-export owner-corroboration channel producer (`ch.prove({ corroboration })`) and its
  // receipt-normalizer id field; the edited packed normalizer line was unpacked by the same <=140-char gate.
  const sdkLoc = loc(read(SDK_TS))
  assert.ok(sdkLoc <= 736, `worker/kovo_verify/kovo_verify.ts is ${sdkLoc} LOC (must be <= 736)`)
  assert.equal(read(SDK_TS).includes('new RegExp('), false)
})

test('identical runtime behavior: both copies produce identical outputs and diagnostics on a shared corpus', () => {
  const sealed = { handle: 'cap:hop_1:k', meta: {}, exchangeId: 'ex_1' }
  const corpus: unknown[] = [
    undefined, null, 'cap:x', [], {}, { secretHandle: 'cap:a', payload: 'p' },
    { handle: { handle: ' cap:b ' }, data: { z: 1, a: [2] }, alg: 'SHA512', encoding: 'base64url' },
    { handle: { derivedHandle: 'cap:b' }, payload: 'p' }, { literalKey: 'lk', payload: 'p' },
    { literalKey: 'lk', secret_handle: 'cap:s', payload: 'p' },
    { capability: sealed, body: [1, 2], hopReceiptId: 'h1', slot: 's1' }, { keyHandle: 'cap:c', message: '' }, { secretHandle: 'cap:a' }, { payload: 'p' }, { secretHandle: '  ', payload: 'p' },
    { secretHandle: 'cap:a', payload: 7 }, { secretHandle: 'cap:a', payload: 'p', alg: 'md5' }, { secretHandle: 'cap:a', payload: 'p', encoding: 'base32' }, { inputHandle: 'cap:i', prefix: 'p:', suffix: ':s', alg: 'sha1' },
    { inputHandle: 'cap:i', prefix: 3 }, { inputHandle: { handle: 'cap:n' }, payload: { a: 1 } }, { 'we!rd key': 1 },
  ]
  assert.deepEqual(Object.keys(sharedContract).filter(k => typeof (sharedContract as Record<string, unknown>)[k] === 'function').sort(),
    ['WorkerRpcContractError', 'normalizeHashArgs', 'normalizeHmacSignArgs'], 'runtime surface: only the host-run crypto normalizers (+ error type)')
  for (const fn of ['normalizeHmacSignArgs', 'normalizeHashArgs'] as const) {
    for (const input of corpus) {
      const a = outcome(() => (workerContract[fn] as (x: unknown) => unknown)(input)), b = outcome(() => (sharedContract[fn] as (x: unknown) => unknown)(input))
      assert.deepEqual(a, b, `${fn}(${JSON.stringify(input)})`)
    }
  }
})

// ---------------------------------------------------------------------------
// 2. Canonical crypto alias normalizers
// ---------------------------------------------------------------------------
const { normalizeHmacSignArgs, normalizeHashArgs, WorkerRpcContractError } = sharedContract
const KEY = 'cap:hop_1:signing_key'
const sealedKeyOf = (a: ReturnType<typeof normalizeHmacSignArgs>): string =>
  a.keySource === 'sealed' ? a.secretHandle : `literal:${a.literalKey}`

test('normalizeHmacSignArgs: every handle alias (incl. sealed { handle } objects) and payload alias', () => {
  const handles: Array<[string, Record<string, unknown>]> = [
    ['secretHandle', { secretHandle: KEY }], ['handle', { handle: KEY }], ['capability', { capability: KEY }], ['keyHandle', { keyHandle: KEY }],
    ['nested { handle }', { capability: { handle: KEY } }], ['padded { handle }', { handle: { handle: ` ${KEY} ` } }],
    ['sealed result', { secretHandle: { handle: KEY, meta: {}, exchangeId: 'ex_9', sealExchangeId: 'ex_10', scrubbedPreview: '' } }],
    ['padded', { capability: `  ${KEY}  ` }], ['legacy secret', { secret: KEY }], ['legacy key', { key: KEY }],
    ['legacy secret_handle', { secret_handle: KEY }],
  ]
  for (const [label, form] of handles) {
    const expected = { keySource: 'sealed', secretHandle: KEY, payload: 'p', alg: 'sha256', encoding: 'hex' }
    assert.deepEqual(normalizeHmacSignArgs({ ...form, payload: 'p' }), expected, label)
  }
  assert.equal(sealedKeyOf(normalizeHmacSignArgs({ secretHandle: KEY, handle: 'cap:other', payload: 'p' })), KEY, 'secretHandle wins')
  const hmacKey = (args: Record<string, unknown>): string => sealedKeyOf(normalizeHmacSignArgs({ ...args, payload: 'p' }))
  assert.equal(hmacKey({ keyHandle: 'cap:kh', secret: 'cap:s' }), 'cap:kh', 'canonical alias wins over legacy')
  assert.equal(hmacKey({ key: 'cap:k', secret_handle: 'cap:sh' }), 'cap:k', 'secret_handle is the last-resort alias')
  // Only the documented `handle` field of a capability object is read: alias keys, nesting and arrays are never guessed.
  const unguessed = [
    { handle: { derivedHandle: KEY } }, { capability: { capability: { handle: KEY } } },
    { keyHandle: [KEY] }, { secretHandle: { handle: [KEY] } },
  ]
  for (const form of unguessed) {
    const msg = errorOf(() => normalizeHmacSignArgs({ ...form, payload: 'p' }))
    assert.ok(msg.includes('hmac_sign.secretHandle: requires secretHandle'), JSON.stringify(form))
  }
  // Host-only literalKey key source (exactly one of handle / literalKey).
  assert.deepEqual(normalizeHmacSignArgs({ literalKey: 'lk', data: { a: 1 }, algorithm: 'sha512' }),
    { keySource: 'literal', literalKey: 'lk', payload: '{"a":1}', alg: 'sha512', encoding: 'hex' })
  const both = errorOf(() => normalizeHmacSignArgs({ capability: KEY, literalKey: 'lk', payload: 'p' }))
  assert.ok(both.includes('hmac_sign.literalKey: accepts either secretHandle or literalKey, not both'), both)
  assert.match(errorOf(() => normalizeHmacSignArgs({ literalKey: '', payload: 'p' })), /hmac_sign\.secretHandle: requires secretHandle/, 'empty literalKey is absent')

  const exact = '{ "b" : 2,\n  "a":1 }  '
  for (const alias of ['payload', 'data', 'body', 'message', 'input'] as const) assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, [alias]: exact }).payload, exact, `${alias}: string bytes kept exactly`)
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, payload: '' }).payload, '', 'empty string is a valid payload')
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, data: { action: 'export', n: [1, 2] } }).payload, '{"action":"export","n":[1,2]}', 'objects JSON.stringify')
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, body: ['a', 1] }).payload, '["a",1]', 'arrays JSON.stringify')
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, payload: 'first', data: 'second' }).payload, 'first', 'payload wins')
})

test('normalizeHmacSignArgs: alg/encoding defaults + validation, slot passthrough, crisp diagnostics', () => {
  const full = { secretHandle: KEY, payload: 'p', alg: ' SHA384 ', encoding: 'Base64', hopReceiptId: ' hop_2 ', slot: 'sig' }
  assert.deepEqual(normalizeHmacSignArgs(full),
    { keySource: 'sealed', secretHandle: KEY, payload: 'p', alg: 'sha384', encoding: 'base64', hopReceiptId: 'hop_2', slot: 'sig' })
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', algorithm: 'sha512' }).alg, 'sha512')
  assert.equal(normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', hash: 'sha512' }).alg, 'sha512')
  const blankSlots = normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', hopReceiptId: '  ', slot: '' })
  assert.deepEqual(Object.keys(blankSlots).sort(), ['alg', 'encoding', 'keySource', 'payload', 'secretHandle'], 'blank slot ids dropped')
  const badAlg = errorOf(() => normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', alg: 'md5' }))
  assert.ok(badAlg.includes('hmac_sign.alg: Unsupported hmac_sign alg "md5"; must be one of sha256 | sha384 | sha512 (default sha256)'), badAlg)
  const badEnc = errorOf(() => normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', encoding: 'base32' }))
  assert.ok(badEnc.includes('hmac_sign.encoding: Unsupported hmac_sign encoding "base32"; must be one of hex | base64 | base64url'), badEnc)
  assert.match(errorOf(() => normalizeHmacSignArgs({ secretHandle: KEY, payload: 'p', alg: 256 })), /Unsupported hmac_sign alg \(number\)/)

  const missingHandle = errorOf(() => normalizeHmacSignArgs({ capabilty: KEY, data: 'p', algorithm: 'sha256' }))
  for (const needle of ['requires secretHandle', 'secretHandle: cap.handle', 'payload: bodyStr', "alg: 'sha256'", "encoding: 'hex'", 'aliases: secretHandle | handle | capability | keyHandle', 'received keys: [capabilty, data, algorithm]']) {
    assert.ok(missingHandle.includes(needle), `${needle} in ${missingHandle}`)
  }
  for (const blank of [{ secretHandle: '', payload: 'p' }, { capability: '   ', payload: 'p' }, { handle: { handle: '' }, payload: 'p' }, { capability: { nope: 1 }, payload: 'p' }]) {
    assert.match(errorOf(() => normalizeHmacSignArgs(blank)), /hmac_sign\.secretHandle: requires secretHandle/, JSON.stringify(blank))
  }
  const missingPayload = errorOf(() => normalizeHmacSignArgs({ literalKey: 'lk', payload: null }))
  assert.ok(missingPayload.includes('hmac_sign.payload: requires a string payload or a JSON object/array to stringify (aliases: payload | data | body | message'), missingPayload)
  assert.ok(missingPayload.includes('got none; received keys: [literalKey, payload]'), missingPayload)
  assert.match(errorOf(() => normalizeHmacSignArgs({ secretHandle: KEY, payload: 42 })), /hmac_sign\.payload: requires a string payload .*got number/)
  assert.match(errorOf(() => normalizeHmacSignArgs('cap:x')), /hmac_sign\.args: expected an options object .*got string/)
  const err = (() => { try { normalizeHmacSignArgs({}) } catch (e) { return e } })()
  assert.ok(err instanceof WorkerRpcContractError && err.op === 'hmac_sign' && err.field === 'secretHandle')
  assert.equal(errorOf(() => normalizeHmacSignArgs({ secretHandle: 'cap:SECRETVALUE' + '' })).includes('SECRETVALUE'), false, 'diagnostics list key names, never values')
})

test('normalizeHashArgs: handle aliases, prefix/suffix/alg/encoding/slots, payload passthrough, diagnostics', () => {
  const src = 'cap:hop_1:invite'
  const hashForms = [
    ['inputHandle', { inputHandle: src }], ['secretHandle', { secretHandle: src }], ['handle', { handle: src }],
    ['capability', { capability: src }],
    ['keyHandle', { keyHandle: src }], ['nested', { inputHandle: { handle: src } }], ['nested capability', { capability: { handle: src } }],
    ['legacy sourceHandle', { sourceHandle: src }],
  ] as const
  for (const [label, form] of hashForms) {
    assert.deepEqual(normalizeHashArgs(form), { inputHandle: src, alg: 'sha256', encoding: 'hex' }, label)
  }
  assert.equal(normalizeHashArgs({ handle: src, secretHandle: 'cap:other' }).inputHandle, src, 'host precedence: inputHandle ?? handle ?? capability ?? secretHandle')
  assert.deepEqual(normalizeHashArgs({ inputHandle: src, alg: 'SHA1', encoding: 'base64url', prefix: 'p:', suffix: '', hopReceiptId: 'h', slot: 's' }), { inputHandle: src, alg: 'sha1', encoding: 'base64url', prefix: 'p:', suffix: '', hopReceiptId: 'h', slot: 's' })
  assert.equal(normalizeHashArgs({ inputHandle: src, algorithm: 'sha512' }).alg, 'sha512')
  assert.match(errorOf(() => normalizeHashArgs({ inputHandle: src, alg: 'sha384' })), /hash\.alg: Unsupported hash alg "sha384"; must be one of sha256 \| sha512 \| sha1/)
  assert.match(errorOf(() => normalizeHashArgs({ inputHandle: src, prefix: 42 })), /hash\.prefix: prefix\/suffix must be strings; got number/)
  assert.match(errorOf(() => normalizeHashArgs({ capability: { derivedHandle: src } })), /hash\.inputHandle: requires inputHandle/, 'alias keys never guessed')
  // payload is never silently dropped: carried through serialized (and never folded into prefix/suffix).
  assert.deepEqual(normalizeHashArgs({ inputHandle: src, data: { a: 1 } }), { inputHandle: src, alg: 'sha256', encoding: 'hex', payload: '{"a":1}' })
  assert.equal(normalizeHashArgs({ inputHandle: src, message: 'm' }).payload, 'm')
  assert.match(errorOf(() => normalizeHashArgs({ inputHandle: src, payload: true })), /hash\.payload: must be a string or a JSON object\/array/)
  const missing = errorOf(() => normalizeHashArgs({ input_handle: src, algorithm: 'sha1' }))
  for (const needle of ['hash.inputHandle: requires inputHandle', 'inputHandle: cap.handle', "alg: 'sha256'", "encoding: 'hex'", 'aliases: inputHandle | secretHandle | handle | capability | keyHandle', 'received keys: [input_handle, algorithm]']) {
    assert.ok(missing.includes(needle), `${needle} in ${missing}`)
  }
})

// ---------------------------------------------------------------------------
// 3. Typed shapes + action union
// ---------------------------------------------------------------------------
test('race-burst wire result types and WorkerRpcAction union are shape-correct (compile-time + runtime)', () => {
  const res: RaceBurstWireExchange = { exchangeId: 'ex_1', stagedPath: null, origin: 'http://a.test', finalOrigin: 'http://a.test', redirectOrigins: [], originHint: 'http://b.test', status: 200, mediaType: 'application/json', respHeaders: { 'set-cookie': ['a=1'] }, setCookies: ['a=1'], bodyBytes: 2, bodySha256: '0'.repeat(64), bodyPreview: '{}', durationMs: 3, json: {}, body: {}, text: '{}' }
  const sdkRes: SdkRaceBurstWireExchange = res // worker copy and shared copy are structurally identical
  const burstRes: RaceBurstWireResponse = {
    mode: 'h2-single-packet', fallbackReason: null, raceBatchId: 'rb_1', count: 2, stagedPath: null, summary: {},
    results: [res, res], exchanges: [res], baseline: null, post: res,
  }
  assert.equal(sdkRes.originHint, 'http://b.test')
  const raceResult: WorkerRpcResult<'http.race_burst'> = burstRes
  assert.equal(raceResult.results.length, 2)

  const ops = sharedContract.WORKER_RPC_OPS
  assert.equal(ops.length, 19); assert.equal(new Set(ops).size, ops.length, 'unique ops')
  assert.deepEqual(Object.keys(sharedContract.WORKER_RPC_WIRE_OPS).sort(), [...ops].sort(), 'every op has a wire op')
  const actions: WorkerRpcAction[] = [
    { op: 'http.send', args: { path: '/a', method: 'GET' } }, { op: 'http.race_burst', args: { requests: [{ path: '/a', method: 'POST' }, { path: '/a', method: 'POST' }], barrier: 'auto' } },
    { op: 'crypto.hmac_sign', args: { secretHandle: KEY, payload: 'p', alg: 'sha256', hopReceiptId: 'h', slot: 's' } }, { op: 'crypto.hash', args: { inputHandle: KEY, prefix: 'p' } },
    { op: 'composite.verify', args: { receipt: { chainId: 'c', terminalVulnClass: 'idor', hops: [], terminalImpact: { terminalHopId: 'h1' } } } },
    { op: 'prove.boolean_diff', args: { control: '/a', variant: '/b', mode: 'boolean' } },
  ]
  const describe = (a: WorkerRpcAction): string => {
    switch (a.op) { // discriminated narrowing on `op`
      case 'crypto.hmac_sign': return `hmac:${a.args.secretHandle}`
      case 'http.race_burst': return `race:${a.args.requests.length}`
      default: return a.op
    }
  }
  assert.deepEqual(actions.map(describe), ['http.send', 'race:2', `hmac:${KEY}`, 'crypto.hash', 'composite.verify', 'prove.boolean_diff'])
  const hmacAction: WorkerRpcActionOf<'crypto.hmac_sign'> = { op: 'crypto.hmac_sign', args: { secretHandle: KEY, payload: { a: 1 } } }
  const sdkHmac: HmacSignInput = hmacAction.args; const contractHmac: SdkHmacSignInput = sdkHmac
  const hashResult: WorkerRpcResult<'crypto.hash'> | undefined = undefined
  const someOp: WorkerRpcOp = 'composite.verify'
  assert.equal(contractHmac.secretHandle, KEY); assert.equal(hashResult, undefined); assert.ok((ops as readonly string[]).includes(someOp))
})

test('RpcEnvelope + AsyncAwaitResult are discriminated unions: illegal reply states are unrepresentable', () => {
  const okEnv: RpcEnvelope = { ok: true, result: { a: 1 } }
  const errEnv: RpcEnvelope = { ok: false, error: 'denied' }
  // @ts-expect-error a failed reply MUST carry its error
  const missingError: RpcEnvelope = { ok: false }
  // @ts-expect-error a successful reply cannot also carry an error
  const okWithError: RpcEnvelope = { ok: true, result: 1, error: 'x' }
  // @ts-expect-error a failed reply cannot also carry a result
  const errWithResult: RpcEnvelope = { ok: false, error: 'x', result: 1 }
  const unwrap = (e: RpcEnvelope): string => (e.ok ? JSON.stringify(e.result) : `error:${e.error}`)
  assert.deepEqual([okEnv, errEnv].map(unwrap), ['{"a":1}', 'error:denied'])
  assert.equal([missingError, okWithError, errWithResult].length, 3)

  const poll = { pollRecordId: 'poll-1', evidence: {}, exchangeId: null, exchange: null } as const
  const timeout: AsyncAwaitResult = { ...poll, converged: false, status: 'timeout' }
  // @ts-expect-error a converged poll MUST carry its matching exchange
  const convergedNoExchange: AsyncAwaitResult = { ...poll, converged: true, status: 'converged' }
  // @ts-expect-error `converged: false` cannot report `status: 'converged'`
  const contradictory: AsyncAwaitResult = { ...poll, converged: false, status: 'converged' }
  const describePoll = (r: AsyncAwaitResult): string => (r.converged ? r.exchange.exchangeId : r.status)
  assert.equal(describePoll(timeout), 'timeout')
  assert.equal([convergedNoExchange, contradictory].length, 2)
})

test('wire op map is pinned to real SDK call sites and host dispatchers', () => {
  // The PTC runtime (host `PtcRpcServer`, worker `ptc_client.ts`, bridge `op: 'ptc'`) is retired; every wire op is a
  // live `VerifyRpcServer` dispatch sent by the kovo_verify SDK.
  const sdk = read(SDK_TS), verifyRpc = read(join(REPO_ROOT, 'src/server/verify/rpc/verify-rpc.ts'))
  for (const [op, wire] of Object.entries(sharedContract.WORKER_RPC_WIRE_OPS)) {
    assert.ok(sdk.includes(`'${wire}'`), `kovo_verify.ts must send '${wire}' for ${op}`)
    assert.ok(verifyRpc.includes(`'${wire}'`), `verify-rpc.ts must dispatch '${wire}' for ${op}`)
  }
})

test('CompositeReceiptStep / CompositeCausalEdge are shape-identical to the SDK HopReceiptInput / CausalEdgeInput (compile-time)', () => {
  // Runtime composite validation is host-owned (composite receipt schema); the contract only carries the shared types.
  const edges: CompositeCausalEdge[] = [
    { kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: KEY, sourceExchangeId: 'ex_1' },
    { kind: 'derived_crypto_binding', fromHopId: 'h1', toHopId: 'h2', sourceCapabilityId: KEY, derivedCapabilityId: 'cap:hop_2:sig', alg: 'sha256' },
    {
      kind: 'state_transition_binding', fromHopId: 'h1', toHopId: 'h3', entityId: 'order_1',
      ablationExchangeIds: ['ex_5'], mutationKind: 'refund',
    },
    { kind: 'async_pivot_binding', fromHopId: 'h3', toHopId: 'h4', correlationId: 'job_1', channel: 'poll_convergence', pollRecordId: 'p1' },
  ]
  const kinds: CompositeCausalEdgeKind[] = edges.map(e => e.kind)
  const asSdkEdges: CausalEdgeInput[] = edges // CompositeCausalEdge ≡ kovo_verify CausalEdgeInput
  const s: CompositeReceiptStep = { hopId: 'h1', surface: 'http', target: { origin: 'http://a.test', method: 'POST', pathAndQuery: '/api/x' }, claimedDelta: 'created', exchangeIds: ['ex_1'] }
  const asSdkHop: HopReceiptInput = s
  assert.deepEqual(kinds, ['value_binding', 'derived_crypto_binding', 'state_transition_binding', 'async_pivot_binding'])
  assert.equal(asSdkEdges.length, 4); assert.equal(asSdkHop.hopId, 'h1')
})

test('SealCapabilityKind mirrors the kovo_verify.ts SealCapabilityInput.kind union exactly', () => {
  const unionOf = (path: string, pick: (sf: ts.SourceFile) => ts.TypeNode | undefined): string[] => {
    const node = pick(ts.createSourceFile(path, read(path), ts.ScriptTarget.Latest, true))
    assert.ok(node && ts.isUnionTypeNode(node), `${path}: union not found`)
    return node.types.map(t => (ts.isLiteralTypeNode(t) && ts.isStringLiteral(t.literal) ? t.literal.text : '?')).sort()
  }
  const sdkKinds = unionOf(SDK_TS, sf => {
    const decl = sf.statements.find((s): s is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(s) && s.name.text === 'SealCapabilityInput')
    const member = decl?.members.find((m): m is ts.PropertySignature => ts.isPropertySignature(m) && m.name.getText(sf) === 'kind')
    return member?.type
  })
  for (const p of [WORKER_CONTRACT, SHARED_CONTRACT]) {
    const kinds = unionOf(p, sf => sf.statements.find((s): s is ts.TypeAliasDeclaration => ts.isTypeAliasDeclaration(s) && s.name.text === 'SealCapabilityKind')?.type)
    assert.deepEqual(kinds, sdkKinds, p)
  }
})

// ---------------------------------------------------------------------------
// 4. Type-only consumption + standalone staging
// ---------------------------------------------------------------------------
test('worker SDK references the contract type-only (zero runtime import) and keeps its own runtime surface', () => {
  const refs = moduleRefs(SDK_TS).filter(r => !r.spec.startsWith('node:'))
  assert.ok(refs.length >= 1, 'kovo_verify.ts must consume the shared contract')
  for (const r of refs) {
    assert.equal(r.spec, '../rpc-contract.ts', 'kovo_verify.ts: only the shared contract may be referenced')
    assert.equal(r.typeOnly, true, `kovo_verify.ts: '${r.spec}' must be import type / export type (erased by type stripping)`)
  }
  const sdk = read(SDK_TS)
  assert.match(sdk, /export interface SealCapabilityInput \{/, 'SealCapabilityInput stays declared in kovo_verify.ts')
  for (const sym of ['VerifyContext', 'ChainBuilder', 'runVerification', 'runEntrypoint', 'defineVerification', 'hydrateExchange', 'unwrapCapabilityHandle', 'normalizeCompositeReceipt', 'resolveUniversalPrimitive', 'KovoSdkPreflightError', 'KOVO_VERIFY_SDK_VERSION', 'UNIVERSAL_EVIDENCE_PRIMITIVES', 'primitives']) {
    assert.ok(new RegExp(`export (?:async )?(?:class|function|const) ${sym}\\b`).test(sdk), `kovo_verify.ts must still export ${sym}`)
  }
})

test('kovo_verify.ts executes standalone when staged alone (no rpc-contract.ts on disk)', () => {
  const root = mkdtempSync(join(tmpdir(), 'v9-rpc-standalone-'))
  try {
    const dir = join(root, 'a', 'b'); mkdirSync(dir, { recursive: true })
    copyFileSync(SDK_TS, join(dir, 'kovo_verify.ts'))
    writeFileSync(join(dir, 'context.json'), JSON.stringify({ nonce: 'n1', runId: 'r1', targetOrigins: ['http://app.test'], sdkVersion: 'kovo_verify/v8' }))
    writeFileSync(join(dir, 'token'), 'tok')
    for (const p of [join(root, 'rpc-contract.ts'), join(root, 'a', 'rpc-contract.ts'), join(dir, 'rpc-contract.ts')]) assert.equal(existsSync(p), false)
    const entry = [
      "import { VerifyContext, unwrapCapabilityHandle, resolveUniversalPrimitive, normalizeCompositeReceipt, KOVO_VERIFY_SDK_VERSION } from './kovo_verify.ts'",
      'const ctx = new VerifyContext()',
      "const receipt = normalizeCompositeReceipt({ chainId: 'c', terminalVulnClass: 'IDOR', hops: [], terminalImpact: { terminalHopId: 'h' } }, 'http://app.test')",
      "console.log(JSON.stringify({ v: KOVO_VERIFY_SDK_VERSION, origin: ctx.targetOrigin, cap: unwrapCapabilityHandle({ handle: 'cap:x' }), prim: resolveUniversalPrimitive('dual_tenant_abac'), tv: receipt.receipt.terminalVulnClass }))",
    ].join('\n')
    writeFileSync(join(dir, 'entry.ts'), entry)
    const run = spawnSync(process.execPath, [join(dir, 'entry.ts')], {
      cwd: dir, encoding: 'utf8', timeout: 20_000,
      env: { ...process.env, KOVO_RPC_CONTEXT_FILE: join(dir, 'context.json'), KOVO_RPC_TOKEN_FILE: join(dir, 'token'), KOVO_RPC_SOCKET: join(dir, 'none.sock'), KOVO_VERIFY_NONCE: 'n1' },
    })
    assert.equal(run.status, 0, `standalone run failed (ERR_MODULE_NOT_FOUND would mean a runtime contract import): ${run.stderr.slice(0, 600)}`)
    assert.deepEqual(JSON.parse(run.stdout.trim().split('\n').at(-1)!), { v: 'kovo_verify/v8', origin: 'http://app.test', cap: 'cap:x', prim: 'access_differential', tv: 'idor' })
  } finally { rmSync(root, { recursive: true, force: true }) }
})

// ---------------------------------------------------------------------------
// 5. Live SDK ↔ contract alias parity (mock RPC host)
// ---------------------------------------------------------------------------
async function mockHost(t: TestContext): Promise<{ ctx: VerifyContext; calls: Array<{ op: string; args: Record<string, unknown> }> }> {
  const dir = mkdtempSync(join(tmpdir(), 'v9-rpc-mock-')), socketPath = join(dir, 'rpc.sock'), calls: Array<{ op: string; args: Record<string, unknown> }> = []
  writeFileSync(join(dir, 'context.json'), JSON.stringify({ nonce: 'n', runId: 'r', targetOrigins: ['http://app.test'], sdkVersion: 'kovo_verify/v8' })); writeFileSync(join(dir, 'token'), 't')
  let seq = 0
  const server: Server = createServer((req, res) => {
    let raw = ''; req.setEncoding('utf8'); req.on('data', c => { raw += c })
    req.on('end', () => {
      const { op, args } = JSON.parse(raw) as { op: string; args: Record<string, unknown> }; calls.push({ op, args })
      const h = `cap:hop_1:d_${++seq}`, result = op === 'crypto.hash'
        ? { exchangeId: `ex_${seq}`, attestationId: `ex_${seq}`, handle: h, derivedHandle: h, digest: 'ab', alg: 'sha256', encoding: 'hex', derivedFromCapabilityId: args.inputHandle, attestation: {} }
        : { exchangeId: `ex_${seq}`, handle: h, derivedHandle: h, attestation: { derivedFromCapabilityId: args.secretHandle, alg: 'sha256' } }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify({ ok: true, result }))
    })
  })
  await new Promise<void>(resolve => server.listen(socketPath, resolve))
  const env = withEnv({
    KOVO_RPC_CONTEXT_FILE: join(dir, 'context.json'), KOVO_RPC_TOKEN_FILE: join(dir, 'token'), KOVO_RPC_SOCKET: socketPath,
    KOVO_VERIFY_NONCE: 'n', KOVO_PROOF_RESULT_FILE: join(dir, 'result.json'),
  })
  t.after(async () => {
    env[Symbol.dispose]()
    await new Promise<void>(resolve => server.close(() => resolve())); rmSync(dir, { recursive: true, force: true })
  })
  return { ctx: new VerifyContext(), calls }
}

test('ctx.hmac_sign resolves the same handle/payload as normalizeHmacSignArgs for every canonical alias', async t => {
  const { ctx, calls } = await mockHost(t)
  const forms: Array<Record<string, unknown>> = [
    { secretHandle: KEY, payload: 'p' }, { handle: { handle: KEY }, data: { a: 1 } }, { capability: { handle: KEY }, body: ['x'] },
    { keyHandle: ` ${KEY} `, message: '' },
    { secret: KEY, payload: 'legacy' }, { secret_handle: KEY, payload: 'snake' },
    { secretHandle: KEY, payload: 'p', hopReceiptId: 'hop_3', slot: 'mac' },
  ]
  for (const form of forms) {
    await ctx.hmac_sign(form)
    const sent = calls.at(-1)!, canon = normalizeHmacSignArgs(form)
    assert.equal(sent.op, 'crypto.hmacSign')
    const { secretHandle, payload, hopReceiptId, slot } = sent.args
    assert.deepEqual({ secretHandle, payload, hopReceiptId, slot },
      { secretHandle: sealedKeyOf(canon), payload: canon.payload, hopReceiptId: canon.hopReceiptId, slot: canon.slot },
      JSON.stringify(form))
    assert.deepEqual(normalizeHmacSignArgs(sent.args), canon, `host re-normalizes the SDK wire args identically: ${JSON.stringify(form)}`)
  }
  assert.deepEqual(calls.at(-1)!.args, { secretHandle: KEY, payload: 'p', hopReceiptId: 'hop_3', slot: 'mac' }, 'slot ids forwarded; no alg/encoding injected (host defaults)')
  const before = calls.length
  await assert.rejects(() => ctx.hmac_sign({ capabilty: KEY, payload: 'p' }), (err: unknown) => {
    assert.ok(err instanceof KovoSdkPreflightError && err.record.field === 'secretHandle')
    assert.ok(err.message.includes('aliases: secretHandle | handle | capability | keyHandle'), err.message)
    assert.ok(err.message.includes('received keys: [capabilty, payload]'), err.message)
    return true
  })
  // The SDK reads only the documented `handle` field of a capability object: alias keys / nesting are never guessed.
  for (const secretHandle of [{ derivedHandle: KEY }, { handle: { handle: KEY } }, [KEY]]) {
    await assert.rejects(() => ctx.hmac_sign({ secretHandle, payload: 'p' }), (err: unknown) => err instanceof KovoSdkPreflightError)
    assert.throws(() => normalizeHmacSignArgs({ secretHandle, payload: 'p' }), WorkerRpcContractError, 'host contract rejects it too')
  }
  assert.equal(calls.length, before, 'rejected call never reaches the host')
})

test('ctx.hash resolves the same handle as normalizeHashArgs (incl. keyHandle) and never drops a payload', async t => {
  const { ctx, calls } = await mockHost(t)
  for (const form of [{ inputHandle: KEY }, { secretHandle: KEY }, { handle: { handle: KEY } }, { capability: KEY }, { keyHandle: KEY }, { sourceHandle: KEY }] as Array<Record<string, unknown>>) {
    await ctx.hash(form)
    assert.equal(calls.at(-1)!.args.inputHandle, normalizeHashArgs(form).inputHandle, JSON.stringify(form))
    const label = `host re-normalizes the SDK wire args identically: ${JSON.stringify(form)}`
    assert.deepEqual(normalizeHashArgs(calls.at(-1)!.args), normalizeHashArgs(form), label)
  }
  await ctx.hash({ inputHandle: KEY, prefix: 'p:', data: { a: 1 } })
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: KEY, prefix: 'p:', payload: normalizeHashArgs({ inputHandle: KEY, data: { a: 1 } }).payload })
  await ctx.hash(KEY, 'sha512', 'base64')
  assert.deepEqual(calls.at(-1)!.args, { inputHandle: KEY, alg: 'sha512', encoding: 'base64' }, 'positional form unchanged')
  await assert.rejects(() => ctx.hash({ input_handle: KEY }), (err: unknown) => err instanceof KovoSdkPreflightError && err.message.includes('aliases: inputHandle | secretHandle | handle | capability | keyHandle'))
})
