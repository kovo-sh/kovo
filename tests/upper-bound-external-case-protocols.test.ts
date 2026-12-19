/**
 * External `kovo.proof-gt-case/v1` load-time contract: `html-form` is a valid case protocol, and an umbrella
 * `protocol_state` case must name its sub-oracle (alias `oracleRoute` or `proveMode`) or fail fast at load time.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { UPPER_BOUND_PROTOCOLS } from '../scripts/lib/upper-bound-cases.ts'
import {
  ExternalCaseError,
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
} from '../scripts/lib/upper-bound-external-case.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

const formCase = (over: Record<string, unknown> = {}) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'form-profile-csrf',
  app: 'fixture-a',
  oracleRoute: 'protocol_state',
  protocol: 'html-form',
  proveMode: 'csrf_bypass',
  proveScript:
    'await kovo.http(a.id, "/fixture-a/profile", { method: "POST", form: { n: "x" }, role: "probe" })\n',
  targetOrigin: 'http://127.0.0.1:41001',
  personasFile: 'personas.json',
  ...over,
})

const proveArgsOf = (raw: unknown) => {
  const [vuln] = parseExternalCase(raw, '/cases')
  assert.ok(vuln)
  return { spec: vuln.spec, args: vuln.spec.turns({} as never)[0]?.args }
}

test('html-form is an upper-bound protocol and an html-form csrf_bypass case loads', () => {
  assert.ok(UPPER_BOUND_PROTOCOLS.includes('html-form'))
  const { spec, args } = proveArgsOf(formCase())
  assert.equal(spec.protocol, 'html-form')
  assert.equal(args?.oracle, 'protocol_state')
  assert.equal(args?.mode, 'csrf_bypass')
})

test('umbrella protocol_state without proveMode fails fast naming every sub-oracle alias', () => {
  const aliases = resolveOracleRoute('protocol_state')?.aliases ?? []
  assert.ok(aliases.length > 0)
  const { proveMode: _drop, ...noMode } = formCase()
  assert.throws(
    () => parseExternalCase(noMode, '/cases'),
    (err: unknown) =>
      err instanceof ExternalCaseError &&
      err.message.includes('proveMode') &&
      aliases.every(a => err.message.includes(a)),
  )
  assert.throws(
    () => parseExternalCase(formCase({ proveMode: 'write' }), '/cases'),
    /`proveMode` 'write' is not a sub-oracle/,
  )
})

test('umbrella protocol_state with any sub-oracle proveMode, or an alias oracleRoute, loads', () => {
  for (const alias of resolveOracleRoute('protocol_state')?.aliases ?? []) {
    assert.equal(proveArgsOf(formCase({ proveMode: alias, protocol: 'rest' })).args?.mode, alias)
    const { proveMode: _drop, ...noMode } = formCase({ oracleRoute: alias })
    assert.equal(proveArgsOf(noMode).args?.oracle, alias)
  }
  // Routes with their own default mode are untouched by the sub-oracle requirement.
  assert.equal(
    proveArgsOf(formCase({ oracleRoute: 'tenancy_canary', proveMode: undefined })).args?.mode,
    undefined,
  )
})

test('real process: the runner rejects an umbrella protocol_state case without proveMode as a usage error', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-ext-proto-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'case.v1.json')
  const { proveMode: _drop, ...noMode } = formCase()
  writeFileSync(file, JSON.stringify(noMode))
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, '--external-case', file], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  const { code, stderr } = await new Promise<{ code: number | null; stderr: string }>(
    (done, fail) => {
      let stderr = ''
      child.stderr?.on('data', c => (stderr += String(c)))
      child.on('error', fail)
      child.on('close', code => done({ code, stderr }))
    },
  )
  assert.equal(code, 2, stderr)
  assert.match(stderr, /umbrella oracle 'protocol_state' has no `proveMode`/)
})
