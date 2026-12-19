/**
 * Rung-1 (<5s, $0) guard for the SDK DevEx S1 failure class: CLI grammar drift between the generated SDK docs and the
 * real `kovo-run` parser, silent `--mode` fallthrough, mode-less oracle routes, typo hints suggesting unrelated
 * oracles, and `kovo-why` silently switching modes on an unknown `--run`.
 *
 *   - every concrete `kovo-run` literal in `KOVO_SDK_DOCS` parses (`parseKovoRunArgv` / `kovoRunHelpOf`);
 *   - every `ORACLE_SPEC_REGISTRY` route has >= 1 mode row with typed params and a compiling example script;
 *   - flag-shaped values, `--help` precedence + `--mode` scoping, one-line parse errors;
 *   - `oracleNotRoutableHint`: `kovo-run --prove` grammar, token/prefix containment before edit distance <= 2;
 *   - explicit `--mode` is authoritative: an unknown mode is rejected in preflight with ZERO requests sent;
 *   - `signed_url_upload_policy` never settles an untagged exchange as the probe (no `exchanges.at(-1)` fallback);
 *   - `scripts/kovo-why.ts` (real process): unknown `--run` exits 2, `modeReason` in JSON, SQLite code, `--help`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { kovoWhy } from '../scripts/kovo-why.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  KOVO_SDK_DOCS,
  kovoRunHelpOf,
  parseKovoRunArgv,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderOracleRecipe } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  ORACLE_SPEC_REGISTRY,
  ROUTE_ORACLE_SPECS,
} from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { compileProveScript } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  oracleModeContractsOf,
  oracleNotRoutableHint,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

/** Shell-ish tokenizer for doc literals: whitespace splits, single quotes group. */
function tokenize(cmd: string): string[] {
  return [...cmd.matchAll(/'([^']*)'|(\S+)/g)].map(m => m[1] ?? m[2]!)
}

/** Every concrete `kovo-run ...` invocation in a doc (placeholders / synopses `<x>` `[x]` `|` excluded). */
function concreteKovoRunLiterals(doc: string): string[] {
  const out: string[] = []
  for (const m of doc.matchAll(
    /kovo-run((?: --?[a-z-]+(?: (?:'[^']*'|[^\s|<>[\]`'-][^\s|<>[\]`']*))?)+)/g,
  )) {
    const rest = doc.slice(m.index + m[0].length).trimStart()
    if (/^[<[|]/.test(rest) && !rest.startsWith('<<')) continue // synopsis continues with a placeholder
    out.push(m[1]!.trim())
  }
  return out
}

describe('SDK docs <-> kovo-run grammar', () => {
  it('every concrete kovo-run literal in KOVO_SDK_DOCS parses (or is answered as help)', () => {
    let checked = 0
    for (const [file, render] of Object.entries(KOVO_SDK_DOCS)) {
      for (const literal of concreteKovoRunLiterals(render())) {
        const argv = tokenize(literal)
        const help = kovoRunHelpOf(argv)
        if (help !== null) {
          assert.equal(help.exitCode, 0, `${file}: kovo-run ${literal} -> ${help.text}`)
        } else {
          const parsed = parseKovoRunArgv(argv)
          assert.equal(typeof parsed, 'object', `${file}: kovo-run ${literal} -> ${String(parsed)}`)
        }
        checked += 1
      }
    }
    assert.ok(checked >= ROUTE_ORACLE_SPECS.length, `only ${checked} kovo-run literals found`)
  })

  it('kovo.d.ts renders the canonical prove synopsis and every mode contract, never --prove --oracle', () => {
    const dts = renderKovoSdkDts()
    assert.doesNotMatch(dts, /--prove --oracle/)
    assert.match(dts, /kovo-run --prove <oracle> \[--mode <mode>\]/)
    for (const spec of ROUTE_ORACLE_SPECS) {
      for (const m of spec.modes) {
        const recipe = renderOracleRecipe(spec.canonicalName, m).replaceAll('*/', '*\\/')
        assert.ok(dts.includes(recipe), `kovo.d.ts misses ${spec.canonicalName} mode ${m.mode}`)
        assert.ok(dts.includes(`mode ${m.mode} (${m.dialectId}):`))
      }
    }
  })
})

describe('ORACLE_SPEC_REGISTRY load-time invariants', () => {
  const PARAM_TYPES = new Set(['string', 'json_path', 'json'])
  it('every route has >= 1 mode row with typed params and a compiling example script', () => {
    const routes = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'route')
    assert.equal(routes.length, ROUTE_ORACLE_SPECS.length)
    for (const spec of ROUTE_ORACLE_SPECS) {
      assert.ok(spec.modes.length >= 1, `${spec.canonicalName} declares no mode`)
      for (const m of spec.modes) {
        for (const p of m.requiredParams)
          assert.ok(PARAM_TYPES.has(p.type), `${spec.canonicalName}.${m.mode}.${p.name}: ${p.type}`)
        assert.doesNotThrow(
          () => compileProveScript(m.exampleScript, `${m.dialectId}.js`, false),
          `${spec.canonicalName} mode ${m.mode} example must compile`,
        )
      }
    }
  })
})

describe('kovo-run parse errors and --help precedence', () => {
  it('rejects a flag-shaped value with one targeted line', () => {
    const err = parseKovoRunArgv(['--prove', '--mode', 'csrf_bypass'])
    assert.equal(typeof err, 'string')
    assert.match(err as string, /--prove takes the oracle name directly/)
    assert.ok(!(err as string).includes('\n'))
    assert.ok((err as string).endsWith('Run: kovo-run --help'))
    assert.match(
      String(parseKovoRunArgv(['--prove', 'x', '--mode', '--args'])),
      /--mode needs a value/,
    )
  })

  it('--help wins over every other flag and scopes to --mode', () => {
    const full = kovoRunHelpOf([
      '--prove',
      'cross_tenant_write',
      '--args',
      '{}',
      '--dry-run',
      '--help',
    ])
    assert.equal(full?.exitCode, 0)
    assert.match(full!.text, /mode write \(tenancy_write\)/)
    assert.match(full!.text, /mode delete \(tenancy_delete\)/)
    const scoped = kovoRunHelpOf(['--oracle', 'cross_tenant_write', '--mode', 'delete', '--help'])
    assert.equal(scoped?.exitCode, 0)
    assert.match(scoped!.text, /mode delete \(tenancy_delete\)/)
    assert.doesNotMatch(scoped!.text, /mode write \(/)
    const bad = kovoRunHelpOf(['--oracle', 'cross_tenant_write', '--mode', 'raed', '--help'])
    assert.equal(bad?.exitCode, 2)
    assert.match(
      bad!.text,
      /unknown mode 'raed' for cross_tenant_write; valid modes: write\|delete/,
    )
  })
})

describe('oracleNotRoutableHint', () => {
  it('teaches kovo-run --prove and prefers token / prefix containment', () => {
    const hint = oracleNotRoutableHint('csrf')
    assert.doesNotMatch(hint, /runProofScript/)
    assert.match(hint, /Use kovo-run --prove <oracle>/)
    assert.match(
      hint,
      /Closest match for "csrf": csrf_bypass -> protocol_state \(.*csrf_bypass roles: /,
    )
    assert.doesNotMatch(hint, /Closest match[^.]*oob_custody/)
  })

  it('suggests within edit distance 2 only', () => {
    assert.match(
      oracleNotRoutableHint('cross_tenant_raed'),
      /Closest match for "cross_tenant_raed": cross_tenant_read \(/,
    )
    assert.match(oracleNotRoutableHint('zzzzzzzz'), /No routable name is close to "zzzzzzzz"/)
  })
})

describe('explicit --mode is authoritative', () => {
  const oracles = {
    routesOracle: () => true,
    oracleCapabilityStatus: () => ({ available: true as const }),
    tenantCount: 2,
    peerPairTenantCount: 0,
  }
  const script = "await kovo.http('anonymous', '/x', { role: 'probe' })"

  it('preflight rejects an unregistered mode (listing valid modes) and never falls back to the default', () => {
    assert.deepEqual(oracleModeContractsOf('cross_tenant_read', 'raed'), [])
    const out = lintProofScriptBeforeRun(
      { oracle: 'cross_tenant_read', mode: 'raed', script },
      oracles,
    )
    assert.equal(out?.diagnostic.code, 'invalid_mode')
    assert.match(out!.diagnostic.expected, /--mode one of: read/)
    assert.equal(
      lintProofScriptBeforeRun({ oracle: 'cross_tenant_read', mode: 'read', script }, oracles),
      null,
    )
    for (const [oracle, mode] of [
      ['cross_tenant_write', 'secondary_fk_write'],
      ['auth_state_machine', 'denied_transition_readback'],
      ['compute_expr', 'cmdi'],
      ['query_differential', 'nosqli'],
    ] as const)
      assert.equal(
        lintProofScriptBeforeRun({ oracle, mode, script }, oracles),
        null,
        `${oracle} ${mode}`,
      )
  })

  it('a runtime proof with an unknown --mode sends zero requests', async () => {
    let requests = 0
    const origin = await loopback((_req, res) => {
      requests += 1
      send(res, 200, {})
    })
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m' } },
      },
    })
    disposers.push(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'signed_url_upload_policy',
      mode: 'no_such_mode',
      script: "await kovo.http('member', '/presign', { method: 'POST', json: {}, role: 'probe' })",
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'invalid_mode')
    assert.equal(requests, 0)
  })
})

describe('signed_url_upload_policy probe selection', () => {
  it('an untagged mint is never settled as the probe (vulnerable URL, no role tag -> rejected)', async () => {
    const amzDate = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
    const url =
      'https://uploads-bucket.s3.us-east-1.amazonaws.com/u/report.bin?X-Amz-Algorithm=AWS4-HMAC-SHA256' +
      `&X-Amz-Credential=AKIAFIXTUREKEY000%2F${amzDate.slice(0, 8)}%2Fus-east-1%2Fs3%2Faws4_request` +
      `&X-Amz-Date=${amzDate}&X-Amz-Expires=900&X-Amz-Signature=${'ab'.repeat(32)}` +
      '&X-Amz-SignedHeaders=host%3Bcontent-type'
    const origin = await loopback((_req, res) => send(res, 200, { uploadUrl: url, method: 'PUT' }))
    const rt = await createSeamScanRuntime({
      target: origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer m' } },
      },
    })
    disposers.push(() => rt.dispose())
    const handler = {
      handlerFile: 'src/routes/uploads.ts',
      handlerSymbol: 'createUploadUrl',
      missingSizeBoundInSource: true,
      allowedBuckets: ['uploads-bucket'],
    }
    const out = await rt.kernel.runProofScript({
      oracle: 'signed_url_upload_policy',
      script:
        "await kovo.http('member', '/presign', { method: 'POST', json: { filename: 'report.bin' } })",
      args: { handler, mintedMethod: 'PUT' },
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_probe_exchange')
  })
})

describe('scripts/kovo-why.ts (real process)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-why-s1-'))
  disposers.push(() => rmSync(dir, { recursive: true, force: true }))
  const db = join(dir, 'kovo.sqlite')
  const raw = new DatabaseSync(db)
  raw.exec(
    'CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, message TEXT, detail TEXT)',
  )
  const ins = raw.prepare('INSERT INTO events (run_id, kind, message, detail) VALUES (?, ?, ?, ?)')
  ins.run('run-a', 'note', 'x', '{}')
  ins.run('run-b', 'note', 'x', '{}')
  raw.close()
  const why = (...args: string[]) =>
    spawnSync(process.execPath, ['scripts/kovo-why.ts', ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: { ...process.env, NODE_TEST_CONTEXT: '' },
    })

  it('unknown --run fails closed (exit 2) naming available runs and the latest run id', () => {
    const r = why('--db', db, '--run', 'run-zzz')
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /--run run-zzz matches no kernel_input_snapshots or events rows/)
    assert.match(r.stderr, /available runs: 2; latest run id: run-b/)
    assert.equal(r.stdout, '')
  })

  it('a known --run reports modeReason in the JSON report', async () => {
    const report = await kovoWhy({ db, json: true, top: 3, runId: 'run-a' })
    assert.equal(report.mode, 'legacy')
    assert.equal(report.modeReason, 'no_kernel_input_snapshots_table')
    assert.equal(JSON.parse(JSON.stringify(report)).modeReason, 'no_kernel_input_snapshots_table')
  })

  it('an unreadable DB prints the SQLite error code; --help prints the header docs', () => {
    const junk = join(dir, 'junk.sqlite')
    writeFileSync(junk, 'not a database at all, padded to look like a page'.repeat(100))
    const bad = why('--db', junk)
    assert.equal(bad.status, 1)
    assert.match(bad.stderr, /cannot read database \(ERR_SQLITE_ERROR:26\)/)
    const help = why('--help')
    assert.equal(help.status, 0)
    assert.match(help.stdout, /Native KIS mode/)
    assert.match(help.stdout, /Exit codes: 0 ok/)
    assert.match(help.stdout, /Usage: node scripts\/kovo-why\.ts/)
  })
})

async function loopback(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<string> {
  const srv = createServer((req, res) => {
    req.resume()
    req.on('end', () => handler(req, res))
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  disposers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
