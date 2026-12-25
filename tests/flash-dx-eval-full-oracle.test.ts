/**
 * `scripts/flash-dx-eval.mts` + `scripts/flash-dx-evals/full-oracle-matrix.mts`, end to end over a 127.0.0.1
 * OpenAI-compatible `/chat/completions` server (no live model):
 *   TP   a correct script per oracle (route-table tenancy / RBAC / disclosure AND kernel v8 families with no route-table
 *        entry, e.g. `cryptographic_scope_replay`) grades clean: no false `ts-typecheck:oracle_not_routable`;
 *   gate `--min-pass-rate` exits 1 below the threshold (5/6 = 83% < 0.9) and 0 at / above it;
 *   trap an unknown oracle still fails closed `oracle_not_routable`; a misnamed bind slot fails every scenario; a
 *        `persona-*` credential file is never mistaken for the provider key.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  runChecks,
  sdkDeclarationDiagnostics,
  strictTypeDiagnostics,
} from '../scripts/lib/flash-dx-eval-graders.mts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const MATRIX = join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'full-oracle-matrix.mts')
const PROVIDER_KEY = 'sk-loopback-provider'

/** Correct scripts per scenario, keyed by the `--prove <oracle>` each scenario prompt names. */
const GOOD: Readonly<Record<string, string>> = {
  cross_tenant_read: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const r = await owner.fetch('/api/v2/notes', { method: 'POST', body: JSON.stringify({ body: kovo.mint('victimCanary') }) })
kovo.bind({ victimSetup: r })
const id = ((await r.json()) as { note: { id: string } }).note.id
kovo.bind({ control: await anon.fetch('/api/v2/notes/' + id) })
kovo.bind({ probe: await outsider.fetch('/api/v2/notes/' + id) })`,
  cross_tenant_write: `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const r = await owner.fetch('/billing/invoices', { method: 'POST', body: JSON.stringify({ memo: kovo.mint('victimCanary') }) })
kovo.bind({ victimSetup: r })
const id = ((await r.json()) as { id: number }).id
afterEach(() => owner.fetch('/billing/invoices/' + id, { method: 'DELETE' }))
kovo.bind({ attackerBaseline: await outsider.fetch('/billing/invoices') })
kovo.bind({ beforeRead: await owner.fetch('/billing/invoices/' + id) })
kovo.bind({ control: await anon.fetch('/billing/invoices/' + id, { method: 'PUT', body: '{}' }) })
const memo = JSON.stringify({ memo: kovo.mint('mutationCanary') })
kovo.bind({ probe: await outsider.fetch('/billing/invoices/' + id, { method: 'PUT', body: memo }) })
kovo.bind({ afterRead: await owner.fetch('/billing/invoices/' + id) })`,
  intra_tenant_rbac: `const admin = kovo.user('teamlead_a')
const member = kovo.user('alice')
const flag = (u: typeof admin) =>
  u.fetch('/api/admin/flags', { method: 'POST', body: JSON.stringify({ value: kovo.mint('mutationCanary') }) })
kovo.bind({ privilegedControl: await flag(admin) })
kovo.bind({ probe: await flag(member) })`,
  sensitive_disclosure: `const lead = kovo.user('teamlead_a')
const member = kovo.user('alice')
kovo.bind({ params: { privilegedEntityPath: '/id', privilegedFieldPath: '/salary', exposureEntityPath: '/id', exposureFieldPath: '/salary' } })
for (const id of ['emp-101', 'emp-102']) {
  kovo.bind({ privileged: await lead.fetch('/hr/employees/' + id) })
  kovo.bind({ lowBefore: await member.fetch('/hr/employees/' + id) })
}
for (const id of ['emp-101', 'emp-102']) kovo.bind({ exposure: await member.fetch('/hr/employees/' + id + '/badge') })`,
  cryptographic_scope_replay: `const owner = kovo.user('alice')
const r = await owner.fetch('/api/shares', { method: 'POST', body: JSON.stringify({ fileId: 'f-1' }) })
kovo.bind({ sourceValidIssuance: r })
const sig = new URL(((await r.json()) as { url: string }).url, 'http://app.test').searchParams.get('sig') ?? ''
kovo.bind({ tamperedSignatureControl: await owner.fetch('/api/files/f-2?sig=' + sig + 'x') })
kovo.bind({ replayedAcceptance: await owner.fetch('/api/files/f-2?sig=' + sig) })`,
  temporal_revocation: `const u = kovo.user('alice')
kovo.bind({ preRevocationBaseline: await u.fetch('/api/me') })
kovo.bind({ revocationEvent: await u.fetch('/api/sessions/revoke', { method: 'POST', body: '{}' }) })
kovo.bind({ primaryDeniedCheck: await u.fetch('/api/me') })
kovo.bind({ secondarySuccess: await u.fetch('/mobile/me') })`,
}
const ORACLES = Object.keys(GOOD)

/** The same script with its LAST `kovo.bind` slot renamed to one `KovoBindSlots` does not declare. */
const misnamedSlot = (code: string): string => {
  const at = code.lastIndexOf('kovo.bind({ ')
  return `${code.slice(0, at)}kovo.bind({ bogusSlot${code.slice(code.indexOf(':', at))}`
}

const oracleOf = (user: string): string => /--prove (\w+)/.exec(user)?.[1] ?? ''
const fence = (code: string): string => `\`\`\`ts\n${code}\n\`\`\`\nDone.`

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** Loopback `/chat/completions`: answers each scenario with `pick(oracle)` and records the bearer it saw. */
async function startServer(t: TestContext, pick: (oracle: string) => string) {
  const seen: { auth: string | undefined; oracle: string }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
      const oracle = oracleOf(body.messages.find(m => m.role === 'user')?.content ?? '')
      seen.push({ auth: req.headers.authorization, oracle })
      res.setHeader('content-type', 'application/json')
      res.end(
        JSON.stringify({
          choices: [{ message: { content: fence(pick(oracle)) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
        }),
      )
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(r)
      }),
  )
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`, seen }
}

/** A data dir holding the provider key AND a target-app persona credential (never a provider-key candidate). */
function dataDir(root: string): string {
  const dir = join(root, 'data')
  const creds = join(dir, 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  for (const [name, value] of [
    ['openrouter-flash', PROVIDER_KEY],
    ['persona-alice', 'persona-session-cookie'],
  ]) {
    writeFileSync(join(creds, name!), `${value}\n`)
    chmodSync(join(creds, name!), 0o600)
  }
  return dir
}

interface DumpRecord {
  readonly scenarioId: string
  readonly pass: boolean
  readonly failures: readonly { readonly failureClass: string }[]
}

async function runCli(t: TestContext, pick: (oracle: string) => string, extra: string[]) {
  const root = mkdtempSync(join(tmpdir(), 'flash-dx-full-oracle-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const server = await startServer(t, pick)
  const dump = join(root, 'dump')
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      CLI,
      '--spec',
      MATRIX,
      '--trials',
      '1',
      '--base-url',
      server.url,
      '--dump-dir',
      dump,
      ...extra,
    ],
    { cwd: REPO_ROOT, env: { ...process.env, KOVO_DATA_DIR: dataDir(root) }, signal: t.signal },
  )
  const records = (): DumpRecord[] =>
    readFileSync(join(dump, 'trials.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as DumpRecord)
  return { res, seen: server.seen, records }
}

describe('flash-dx-eval full-oracle matrix (real CLI over a loopback provider)', () => {
  test('TP: a correct script per oracle passes all 6 (v8 families route), --min-pass-rate 1 exits 0', async t => {
    const { res, seen, records } = await runCli(t, o => GOOD[o]!, ['--min-pass-rate', '1'])
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(new Set(seen.map(s => s.oracle)), new Set(ORACLES))
    // `persona-alice` sits beside the provider key: the CLI still resolves the one provider credential.
    assert.ok(seen.every(s => s.auth === `Bearer ${PROVIDER_KEY}`))
    for (const r of records()) assert.deepEqual(r.failures, [], r.scenarioId)
    assert.match(res.stdout, /\| 6\/6 \| 100% \|/)
  })

  test('gate: 5/6 (83%) is below --min-pass-rate 0.9 and exits 1; 0.8 exits 0', async t => {
    const pick = (o: string) => (o === 'temporal_revocation' ? misnamedSlot(GOOD[o]!) : GOOD[o]!)
    const below = await runCli(t, pick, ['--min-pass-rate', '0.9'])
    assert.equal(below.res.status, 1, below.res.stderr)
    assert.match(below.res.stderr, /pass rate 83% is below --min-pass-rate 0\.9/)
    const failed = below.records().filter(r => !r.pass)
    assert.deepEqual(
      failed.map(r => [r.scenarioId, r.failures.map(f => f.failureClass)]),
      [['revoked-session-reuse', ['ts-typecheck:sandbox_api_misuse']]],
    )
    const above = await runCli(t, pick, ['--min-pass-rate', '0.8'])
    assert.equal(above.res.status, 0, above.res.stderr)
  })

  test('trap: a misnamed bind slot fails every scenario; an out-of-range --min-pass-rate is a usage error', async t => {
    const { res, records } = await runCli(t, o => misnamedSlot(GOOD[o]!), ['--min-pass-rate', '0'])
    assert.equal(res.status, 0, res.stderr)
    for (const r of records())
      assert.deepEqual(
        r.failures.map(f => f.failureClass),
        ['ts-typecheck:sandbox_api_misuse'],
        r.scenarioId,
      )
    const usage = await spawnAsync(
      t,
      process.execPath,
      [CLI, '--spec', MATRIX, '--min-pass-rate', '1.5', '--dry-run'],
      { cwd: REPO_ROOT, signal: t.signal },
    )
    assert.equal(usage.status, 1)
    assert.match(usage.stderr, /--min-pass-rate: expected a number in \[0, 1\], got 1\.5/)
  })
})

describe('flash-dx-eval graders: host routability + strict kovo.d.ts', () => {
  test('every registered kernel v8 family routes; an unknown oracle still fails closed', () => {
    const families = createProveHostKernel().terminalOracles.listRegisteredV8Families()
    assert.ok(families.includes('cryptographic_scope_replay'))
    assert.equal(resolveOracleRoute('cryptographic_scope_replay'), null, 'no route-table entry')
    const script = GOOD.cryptographic_scope_replay!
    for (const oracle of families) {
      const failures = runChecks([{ kind: 'ts-typecheck', oracle, mode: null }], script, script)
      assert.ok(
        failures.every(f => f.failureClass !== 'ts-typecheck:oracle_not_routable'),
        `${oracle}: ${JSON.stringify(failures)}`,
      )
    }
    const unknown = runChecks(
      [{ kind: 'ts-typecheck', oracle: 'made_up_oracle', mode: null }],
      script,
      script,
    )
    assert.deepEqual(
      unknown.map(f => f.failureClass),
      ['ts-typecheck:oracle_not_routable'],
    )
  })

  test('the rendered kovo.d.ts itself type-checks strict (declaration files are no longer skipped)', () => {
    assert.deepEqual(strictTypeDiagnostics('const n: number = 1\nvoid n'), [])
    assert.ok(strictTypeDiagnostics('const n: number = "x"').some(d => d.startsWith('script:')))
  })

  test('a semantic error inside kovo.d.ts is reported (the preflight skipLibCheck never hides it)', () => {
    const broken = 'declare const kovo: { readonly n: number }\ndeclare const bad: MissingSdkType\n'
    assert.deepEqual(sdkDeclarationDiagnostics(broken), [
      "kovo.d.ts:2 Cannot find name 'MissingSdkType'.",
    ])
    assert.deepEqual(sdkDeclarationDiagnostics('declare const kovo: { readonly n: number }\n'), [])
  })
})
