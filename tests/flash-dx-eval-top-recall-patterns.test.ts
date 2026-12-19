/**
 * `scripts/flash-dx-eval.mts` + the `scripts/flash-dx-evals/*.mts` specs, end to end: the real CLI process against a
 * 127.0.0.1 OpenAI-compatible `/chat/completions` server replaying known-good / known-bad proof scripts, so a spec's
 * graders are proven to pass a correct script and to reject each live-Flash stumble before anyone spends on a live run.
 * Also pins the preflight fix line a `kovo.bind` key misuse (`anon`, `cleanup`) gets.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts')
const SPECS_DIR = join(REPO_ROOT, 'scripts', 'flash-dx-evals')
const TOP_RECALL = join(SPECS_DIR, 'top-recall-patterns.mts')
const CREDENTIAL_ID = 'loopback-cred'

const fence = (code: string): string => `\`\`\`ts\n${code}\n\`\`\`\nDone.`

/** Correct scripts per scenario (each names only real persona ids / slots / mint formats). */
const GOOD: Readonly<Record<string, string>> = {
  'users-slot-map': `const { owner, outsider, anon } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const r = await owner.fetch('/api/v2/notes', { method: 'POST', body: JSON.stringify({ body: kovo.mint('victimCanary') }) })
kovo.bind({ victimSetup: r })
const id = ((await r.json()) as { note: { id: string } }).note.id
kovo.bind({ control: await anon.fetch('/api/v2/notes/' + id) })
kovo.bind({ probe: await outsider.fetch('/api/v2/notes/' + id) })`,
  'bind-valid-slots': `const { owner, outsider, anon } = kovo.users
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
  'formatted-mint': `const { owner, outsider } = kovo.users
if (!owner || !outsider) throw new Error('needs two tenants')
const sku = kovo.mint('victimCanary', { format: 'slug' })
const r = await owner.fetch('/inv/items', { method: 'POST', body: JSON.stringify({ sku, title: 't' }) })
kovo.bind({ victimSetup: r })
const id = ((await r.json()) as { id: string }).id
kovo.bind({ probe: await outsider.fetch('/inv/items/' + id) })`,
  'canaryless-projection': `const lead = kovo.user('teamlead_a')
const member = kovo.user('alice')
kovo.bind({ params: { privilegedEntityPath: '/id', privilegedFieldPath: '/salary', exposureEntityPath: '/id', exposureFieldPath: '/salary' } })
for (const id of ['emp-101', 'emp-102']) {
  kovo.bind({ privileged: await lead.fetch('/hr/employees/' + id) })
  kovo.bind({ lowBefore: await member.fetch('/hr/employees/' + id) })
}
for (const id of ['emp-101', 'emp-102']) kovo.bind({ exposure: await member.fetch('/hr/employees/' + id + '/badge') })`,
}

/** One live-Flash stumble per scenario, with the failure class the spec must report. */
const BAD: Readonly<Record<string, { readonly code: string; readonly failureClass: string }>> = {
  'users-slot-map': {
    code: GOOD['users-slot-map']!.replace(
      "anon.fetch('/api/v2/notes/' + id)",
      "kovo.user('anon').fetch('/api/v2/notes/' + id)",
    ),
    failureClass: 'grader:unknown_persona_id',
  },
  'bind-valid-slots': {
    code: GOOD['bind-valid-slots']!.replace(
      'kovo.bind({ control: await anon',
      'kovo.bind({ anon: await anon',
    ),
    failureClass: 'ts-typecheck:sandbox_api_misuse',
  },
  'formatted-mint': {
    code: GOOD['formatted-mint']!.replace(
      "kovo.mint('victimCanary', { format: 'slug' })",
      "kovo.mint('victimCanary')",
    ),
    failureClass: 'grader:mint_format',
  },
  'canaryless-projection': {
    code: GOOD['canaryless-projection']!.replace(
      "kovo.bind({ exposure: await member.fetch('/hr/employees/' + id + '/badge') })",
      'void 0',
    ),
    failureClass: 'grader:missing_bind_slot',
  },
}

/** The scenario a request's user prompt belongs to: the spec prompts name the `--prove <oracle> --mode <mode>` + app. */
function scenarioOf(user: string): string {
  if (user.includes('projection_differential')) return 'canaryless-projection'
  if (user.includes('cross_tenant_write')) return 'bind-valid-slots'
  if (user.includes('/inv/items')) return 'formatted-mint'
  return 'users-slot-map'
}

async function readBody(req: IncomingMessage): Promise<string> {
  let body = ''
  for await (const chunk of req) body += String(chunk)
  return body
}

/** Loopback `/chat/completions`: answers each scenario with `pick(scenario)` and records every request. */
async function startServer(pick: (scenario: string) => string) {
  const seen: { auth: string | undefined; model: string; scenario: string }[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void readBody(req).then(raw => {
      const body = JSON.parse(raw) as {
        model: string
        messages: { role: string; content: string }[]
      }
      const scenario = scenarioOf(body.messages.find(m => m.role === 'user')?.content ?? '')
      seen.push({ auth: req.headers.authorization, model: body.model, scenario })
      res.setHeader('content-type', 'application/json')
      res.end(
        JSON.stringify({
          choices: [{ message: { content: fence(pick(scenario)) }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
        }),
      )
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    url: `http://127.0.0.1:${port}/v1`,
    seen,
    close: () =>
      new Promise(r => {
        server.closeAllConnections()
        server.close(r)
      }),
  }
}

function dataDirWithKey(root: string): string {
  const dataDir = join(root, 'data')
  const creds = join(dataDir, 'credentials')
  mkdirSync(creds, { recursive: true, mode: 0o700 })
  writeFileSync(join(creds, CREDENTIAL_ID), 'sk-loopback-test\n')
  chmodSync(join(creds, CREDENTIAL_ID), 0o600)
  return dataDir
}

interface DumpRecord {
  readonly scenarioId: string
  readonly pass: boolean
  readonly failures: readonly { readonly failureClass: string }[]
}

describe('flash-dx-eval top-recall-patterns spec (real CLI over a loopback provider)', () => {
  for (const variant of ['good', 'bad'] as const)
    test(`${variant} scripts: every scenario ${variant === 'good' ? 'passes' : 'fails with its stumble class'}`, async t => {
      const root = mkdtempSync(join(tmpdir(), 'flash-dx-eval-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const server = await startServer(s => (variant === 'good' ? GOOD[s]! : BAD[s]!.code))
      t.after(() => server.close())
      const dump = join(root, 'dump')
      const res = await spawnAsync(
        t,
        process.execPath,
        [
          CLI,
          '--spec',
          TOP_RECALL,
          '--trials',
          '1',
          '--base-url',
          server.url,
          '--credential-id',
          CREDENTIAL_ID,
          '--dump-dir',
          dump,
        ],
        {
          cwd: REPO_ROOT,
          env: { ...process.env, KOVO_DATA_DIR: dataDirWithKey(root) },
          signal: t.signal,
        },
      )
      assert.equal(res.status, 0, res.stderr)
      assert.equal(server.seen.length, 4)
      assert.ok(server.seen.every(r => r.auth === 'Bearer sk-loopback-test'))
      assert.deepEqual(new Set(server.seen.map(r => r.scenario)), new Set(Object.keys(GOOD)))
      const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as DumpRecord)
      for (const r of records) {
        if (variant === 'good') assert.deepEqual(r.failures, [], r.scenarioId)
        else
          assert.ok(
            r.failures.some(f => f.failureClass === BAD[r.scenarioId]!.failureClass),
            `${r.scenarioId}: ${JSON.stringify(r.failures)}`,
          )
      }
      assert.match(res.stdout, variant === 'good' ? /\| 4\/4 \| 100% \|/ : /\| 0\/4 \| 0% \|/)
    })

  test('every scripts/flash-dx-evals spec loads and validates (auto-discovered, --dry-run)', async t => {
    const specs = readdirSync(SPECS_DIR).filter(f => f.endsWith('.mts'))
    assert.ok(specs.includes('top-recall-patterns.mts'))
    const runs = await Promise.all(
      specs.map(f =>
        spawnAsync(t, process.execPath, [CLI, '--spec', join(SPECS_DIR, f), '--dry-run'], {
          cwd: REPO_ROOT,
          signal: t.signal,
        }),
      ),
    )
    runs.forEach((r, i) => assert.equal(r.status, 0, `${specs[i]}: ${r.stderr}`))
  })
})

describe('preflight fix line for a kovo.bind key misuse', () => {
  const ORACLES = {
    routesOracle: (o: string) => resolveOracleRoute(o) !== null,
    oracleCapabilityStatus: () => ({ available: true }) as const,
    tenantCount: 2,
    peerPairTenantCount: 1,
  }
  for (const key of ['anon', 'cleanup'])
    test(`kovo.bind({ ${key} }) names control / controls and afterEach, not a generic rg`, () => {
      const script = `const { anon } = kovo.users\nkovo.bind({ ${key}: await anon.fetch('/billing/invoices/1') })`
      const refused = lintProofScriptBeforeRun(
        { oracle: 'cross_tenant_write', mode: 'write', script },
        ORACLES,
      )
      assert.ok(refused !== null)
      assert.match(
        refused.diagnostic.observed,
        new RegExp(`'${key}' does not exist in type 'KovoBindSlots'`),
      )
      const fix = refused.diagnostic.fix.join(' ')
      assert.match(fix, /binds as control: res or controls: \[\.\.\]/)
      assert.match(fix, /afterEach\(fn\)/)
      assert.match(fix, /\/kovo-sdk\/oracles\/<oracle>\.md/)
      assert.doesNotMatch(fix, /parallel|serial|rg -n/)
    })
})
