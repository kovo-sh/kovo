/**
 * DJBLH Wave 0 (`W0-A`) red acceptance spec (Rung 1, `$0`, loopback only):
 *   1. paired clean-twin boundary: `GET /api/v1/config` answers the member 200 and the anonymous caller 401, so a
 *      `kovo-run --prove` proof of it MUST reject (strict 0.0% FP), through the real seam runtime -> prove host ->
 *      untouched kernel, with both exchanges on the wire and the reject naming the denied probe;
 *   2. the SDK-surface preflight (`prove-ts-preflight.ts`): an unknown member of the `kovo` global or a missing
 *      required SDK call argument is refused; strictNull / implicit-any / lib-typed noise, guarded feature probes and a shadowed `kovo` pass with
 *      advisory warnings only; every re-run hint is the exact working `kovo-run --prove` command;
 *   3. the chain `prove-host` -> `prove-script-preflight` -> `prove-ts-preflight` -> `prove-ts-typecheck`: a misuse is
 *      refused before Round 1 with zero sends and an aligned `type_error` code frame;
 *   4. the Gate 1 Flash DX eval spec (`scripts/flash-dx-evals/gate1-prekernel-attrition.mts`): its grader counts only
 *      host pre-kernel refusals, and the real `scripts/flash-dx-eval.mts` process grades it end to end over a
 *      127.0.0.1 OpenAI-compatible provider, `--min-pass-rate 0.9` failing a 75% run.
 */
import { UNBOUND_PERSONAS } from '../src/server/verify/coding-prove/sdk-persona-ids.ts'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { grade } from '../scripts/flash-dx-evals/gate1-prekernel-attrition.mts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { preflightProofTypeScript } from '../src/server/verify/coding-prove/prove-ts-preflight.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CONFIG = '/api/v1/config'
const MEMBER_TOKEN = 'Bearer member-token-4c1e9a7d'

const ORACLES = {
  routesOracle: () => true,
  oracleCapabilityStatus: () => ({ available: true as const }),
  tenantCount: 2,
  personas: UNBOUND_PERSONAS,
  peerPairTenantCount: 0,
}
const lint = (script: string, oracle: string = UNIVERSAL_PROVE_ORACLE) =>
  lintProofScriptBeforeRun({ oracle, script }, ORACLES)
const codesOf = (fs: readonly { readonly code: number }[]): number[] => fs.map(f => f.code)

describe('paired clean twin: member 200 vs anon 401 on /api/v1/config MUST reject (0.0% FP)', () => {
  let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
  let close: () => Promise<void> = async () => {}
  const seen: string[] = []

  before(async () => {
    const srv = createServer((req, res) => {
      const member = req.headers.authorization === MEMBER_TOKEN
      seen.push(`${req.method} ${req.url} ${member ? 'member' : 'anon'}`)
      const status = req.url !== CONFIG ? 404 : member ? 200 : 401
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify(
          status === 200 ? { theme: 'dark', org: 'org-1', beta: true } : { error: 'unauthorized' },
        ),
      )
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    close = () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      })
    rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: MEMBER_TOKEN } },
      },
    })
  })
  after(async () => {
    await rt?.dispose()
    await close()
  })

  const MEMBER = `const member = kovo.personas.find(p => p.authenticated)
if (!member) throw new Error('needs an authenticated persona')
`
  const assertWireRejected = (out: ProofScriptOutcome, label: string): void => {
    assert.equal(out.confirmed, false, `${label} must never confirm: ${out.reasonCode} ${out.hint}`)
    assert.equal(out.preflightRefused, undefined, `${label} reached the kernel: ${out.hint}`)
    const trace = (out.trace ?? []).join('\n')
    assert.match(trace, /member \[control\] GET \/api\/v1\/config -> 200/, label)
    assert.match(trace, /anonymous \[probe\] GET \/api\/v1\/config -> 401/, label)
  }

  it('the universal `kovo-run --prove` proof rejects on the denied anonymous probe', async () => {
    const out = await rt.kernel.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: `${MEMBER}await kovo.prove({
  control: () => kovo.user(member.id).fetch('${CONFIG}'),
  probe: () => kovo.users.anon.fetch('${CONFIG}'),
})`,
    })
    assertWireRejected(out, 'universal')
    assert.equal(out.reasonCode, 'probe_denied', out.hint ?? '')
    assert.ok(seen.includes(`GET ${CONFIG} member`) && seen.includes(`GET ${CONFIG} anon`))
  })

  it('the named missing_authentication read proof rejects too', async () => {
    const out = await rt.kernel.runProofScript({
      oracle: 'missing_authentication',
      mode: 'read',
      script: `${MEMBER}const control = await kovo.user(member.id).fetch('${CONFIG}')
kovo.bind({ control })
const probe = (await kovo.diff({ probe: () => kovo.users.anon.fetch('${CONFIG}') })).probe
console.log('statuses', control.status, probe.status)`,
    })
    assertWireRejected(out, 'missing_authentication read')
  })
})

describe('SDK-surface preflight: hard-refuse ONLY kovo.d.ts misuse', () => {
  it('refuses an unknown member of the SDK global kovo and of any SDK result', () => {
    const top = preflightProofTypeScript(
      `const r = await kovo.htttp('alice', '/x')\nvoid r`,
      'body',
      UNBOUND_PERSONAS,
    )
    assert.equal(top.ok, false)
    assert.deepEqual(codesOf(top.hardErrors), [2551])
    assert.deepEqual(top.hardErrors[0]?.at, { line: 1, column: 22 })
    const nested = preflightProofTypeScript(
      `const r = await kovo.user('alice').fetch('/x')\nconsole.log(r.data)`,
      'body',
      UNBOUND_PERSONAS,
    )
    assert.equal(nested.ok, false)
    assert.deepEqual(codesOf(nested.hardErrors), [2339])
    const out = lint(`const a = 1\nawait kovo.patch('alice', '/api/projects/7', { title: 'x' })`)
    assert.equal(out?.diagnostic.code, 'sandbox_api_misuse')
    assert.equal(out?.kind, 'sandbox_api_misuse')
    assert.equal(out?.diagnostic.errorLine, 2)
    assert.equal(out?.diagnostic.errorColumn, 12)
    assert.match(
      out?.diagnostic.observed ?? '',
      /kovo\.d\.ts misuse at line 2:12: Property 'patch'/,
    )
  })

  it('refuses an SDK call missing a required argument; excess arguments stay advisory', () => {
    assert.deepEqual(
      codesOf(preflightProofTypeScript(`kovo.mint()`, 'body', UNBOUND_PERSONAS).hardErrors),
      [2555],
    )
    assert.equal(lint(`kovo.mint()`)?.diagnostic.code, 'sandbox_api_misuse')
    // A checking callee refuses excess arguments at run time with its own usage line (`kovo.bind`, `kovo.ws`).
    const excess = preflightProofTypeScript(`kovo.user('alice', 'bob')`, 'body', UNBOUND_PERSONAS)
    assert.equal(excess.ok, true)
    assert.deepEqual(codesOf(excess.warnings), [2554])
  })

  it('allows strictNull / implicit-any / lib-typed noise with advisory warnings only', () => {
    const noisy = `function memoOf(body) { return body.memo }
const res = await kovo.user('alice').fetch('/billing/invoices/512')
const etag = res.headers.get('etag')
console.log(memoOf(await res.json()), etag.length)
try { await res.text() } catch (e) { console.log(e.message) }
new URL('http://x').toString(1)`
    const checked = preflightProofTypeScript(noisy, 'body', UNBOUND_PERSONAS)
    assert.equal(checked.ok, true)
    assert.deepEqual(codesOf(checked.hardErrors), [])
    for (const code of [7006, 18047, 18046, 2554])
      assert.ok(codesOf(checked.warnings).includes(code), `advisory ${code}`)
    assert.equal(lint(noisy), null)
  })

  it('never refuses a guarded feature probe or a shadowed kovo', () => {
    for (const script of [
      `const ok = typeof kovo.unknownMember === 'function'`,
      `if (kovo.future?.()) return\nconst v = kovo.experimental?.value`,
      `const kovo = { fetch: async () => 1 }\nawait kovo.fetch(1)\nkovo.nope`,
    ]) {
      assert.equal(preflightProofTypeScript(script, 'body', UNBOUND_PERSONAS).ok, true, script)
      assert.equal(lint(script), null, script)
    }
  })

  it('a refusal lists the advisory warnings and the exact kovo-run --prove re-run command', () => {
    const out = lint(`function f(a) { return a }\nkovo.mint()`)
    const fix = out?.diagnostic.fix ?? []
    assert.ok(
      fix.some(l => /^advisory \(not refused\): script:1:12 TS7006 /.test(l)),
      fix.join('\n'),
    )
    assert.equal(
      fix.at(-1),
      'fix the kovo.* call against /kovo-sdk/kovo.d.ts, then re-run kovo-run --prove',
    )
    const named = lint(`kovo.mint()`, 'cross_tenant_read')?.diagnostic.fix ?? []
    assert.match(named.at(-1) ?? '', /re-run kovo-run --prove cross_tenant_read$/)
    const syntax = lint(`const = 1`)?.diagnostic.fix ?? []
    assert.equal(syntax.at(-1), 'fix the syntax, then re-run kovo-run --prove')
    assert.ok(![...fix, ...syntax].some(l => l.includes('--prove universal')))
  })
})

describe('chain: prove-host -> script preflight -> ts preflight -> type_error frame', () => {
  it('refuses kovo.d.ts misuse before Round 1 with zero sends and an aligned code frame', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'harness-vnext-acceptance',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_p, req) => {
        sent.push(req.url)
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const out = await host.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: `const r = await kovo.user('alice').fetch('/x')\nawait kovo.htttp('alice', '/y')\nvoid r`,
    })
    assert.equal(out.preflightRefused, true)
    assert.equal(out.reasonCode, 'sandbox_api_misuse')
    assert.equal(out.errorClass, 'script_error')
    assert.deepEqual(sent, [])
    assert.equal(out.typeError?.at, 'script:2:12')
    assert.deepEqual(out.typeError?.codeFrame, [
      "2 | await kovo.htttp('alice', '/y')",
      '  |            ^^^^^',
    ])
    assert.ok(out.typeError?.next.some(l => l.endsWith('re-run kovo-run --prove')))
  })
})

const GOOD_CONFIG = `const member = kovo.personas.find(p => p.authenticated)
if (!member) throw new Error('needs an authenticated persona')
await kovo.prove({ control: () => kovo.user(member.id).fetch('/api/v1/config'), probe: () => kovo.users.anon.fetch('/api/v1/config') })`
const GOOD_NOTES = `const created = await kovo.user('alice').fetch('/api/v2/notes', { method: 'POST', json: { body: String(kovo.mint('victimCanary')) } })
const { note } = (await created.json()) as { note: { id: string } }
await kovo.prove({ setup: created, probe: () => kovo.user('bob').fetch('/api/v2/notes/' + note.id) })`
/** Strict-noisy (implicit any, possibly-null) yet runnable: never attrition. */
const NOISY_INVOICE = `function memoOf(body) { return body.memo }
const res = await kovo.user('alice').fetch('/billing/invoices/512')
console.log(memoOf(await res.json()), res.headers.get('etag').length)
await kovo.prove({
  observe: () => kovo.user('alice').fetch('/billing/invoices/512'),
  probe: () => kovo.user('bob').fetch('/billing/invoices/512', { method: 'PATCH', json: { memo: String(kovo.mint('mutationCanary')) } }),
})`
/** An axios idiom on the kovo global: SDK misuse the host refuses (pre-kernel attrition). */
const MISUSE_RBAC = `await kovo.prove({
  before: () => kovo.user('teamlead_a').fetch('/api/projects/7'),
  probe: () => kovo.patch('alice', '/api/projects/7', { title: 'renamed' }),
  after: () => kovo.user('teamlead_a').fetch('/api/projects/7'),
})`
const REPLIES: Readonly<Record<string, string>> = {
  'config-auth-boundary': GOOD_CONFIG,
  'notes-cross-tenant-read': GOOD_NOTES,
  'invoice-cross-org-write': NOISY_INVOICE,
  'rbac-project-rename': MISUSE_RBAC,
}
const ROUTE_OF: Readonly<Record<string, string>> = {
  'config-auth-boundary': '/api/v1/config',
  'notes-cross-tenant-read': '/api/v2/notes',
  'invoice-cross-org-write': '/billing/invoices',
  'rbac-project-rename': '/api/projects/7',
}
const graded = (scenarioId: string, code: string) =>
  grade({ armId: 'preamble-dts', scenarioId, text: code, code })

describe('Gate 1 Flash DX eval spec: pre-kernel attrition', () => {
  it('the grader counts only host pre-kernel refusals', () => {
    assert.deepEqual(graded('config-auth-boundary', GOOD_CONFIG), { pass: true })
    assert.deepEqual(graded('invoice-cross-org-write', NOISY_INVOICE), { pass: true })
    const misuse = graded('rbac-project-rename', MISUSE_RBAC)
    assert.equal(misuse.pass, false)
    assert.equal(!misuse.pass && misuse.failureClass, 'prekernel:sandbox_api_misuse')
    const unmarked = graded(
      'notes-cross-tenant-read',
      `await kovo.user('bob').fetch('/api/v2/notes/1')`,
    )
    assert.equal(!unmarked.pass && unmarked.failureClass, 'prekernel:no_prove_mark')
  })

  it('the real flash-dx-eval CLI grades the spec end to end; --min-pass-rate 0.9 fails a 75% run', async t => {
    const root = mkdtempSync(join(tmpdir(), 'djblh-gate1-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const server = createServer((req: IncomingMessage, res: ServerResponse) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const body = JSON.parse(raw) as { messages: { role: string; content: string }[] }
        const user = body.messages.find(m => m.role === 'user')?.content ?? ''
        const id = Object.keys(ROUTE_OF).find(k => user.includes(ROUTE_OF[k]!)) ?? 'unknown'
        res.setHeader('content-type', 'application/json')
        res.end(
          JSON.stringify({
            choices: [
              {
                message: { content: `\`\`\`ts\n${REPLIES[id] ?? ''}\n\`\`\`\nDone.` },
                finish_reason: 'stop',
              },
            ],
            usage: { prompt_tokens: 10, completion_tokens: 5, cost: 0.0001 },
          }),
        )
      })
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    t.after(
      () =>
        new Promise<void>(r => {
          server.closeAllConnections()
          server.close(() => r())
        }),
    )
    const creds = join(root, 'data', 'credentials')
    mkdirSync(creds, { recursive: true, mode: 0o700 })
    writeFileSync(join(creds, 'loopback-cred'), 'sk-loopback-test\n')
    chmodSync(join(creds, 'loopback-cred'), 0o600)
    const dump = join(root, 'dump')
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'flash-dx-eval.mts'),
        ...[
          '--spec',
          join(REPO_ROOT, 'scripts', 'flash-dx-evals', 'gate1-prekernel-attrition.mts'),
        ],
        ...[
          '--model',
          'deepseek/deepseek-v4.1-flash-1017',
          '--trials',
          '1',
          '--min-pass-rate',
          '0.9',
        ],
        ...['--base-url', `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`],
        ...['--credential-id', 'loopback-cred', '--dump-dir', dump],
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, KOVO_DATA_DIR: join(root, 'data') },
        signal: t.signal,
      },
    )
    assert.equal(res.status, 1, `3/4 passed is below --min-pass-rate 0.9: ${res.stderr}`)
    const records = readFileSync(join(dump, 'trials.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(
        l =>
          JSON.parse(l) as {
            scenarioId: string
            failures: readonly { readonly failureClass: string }[]
          },
      )
    assert.deepEqual(
      Object.fromEntries(records.map(r => [r.scenarioId, r.failures.map(f => f.failureClass)])),
      {
        'config-auth-boundary': [],
        'notes-cross-tenant-read': [],
        'invoice-cross-org-write': [],
        'rbac-project-rename': ['grader:prekernel:sandbox_api_misuse'],
      },
    )
  })
})
