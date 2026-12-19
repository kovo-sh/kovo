/**
 * Rung-1 (<5s, $0) `kovo-run` CLI ergonomics + read-only `/kovo-sdk` mount:
 *   - `--args '<json>'` forwarding (explore + prove), `--dry-run` switch grammar;
 *   - `kovo-run --help` rendered from `ORACLE_SPEC_REGISTRY` in <5ms (no host call); one oracle's contract is its
 *     `/kovo-sdk/oracles/<oracle>.md` doc;
 *   - first-miss zero-turn recipe card (once per (oracle, mode) per session);
 *   - loopback: a real worker session over the real hosted runtime (`createSeamScanRuntime` -> `CodingProveHost`)
 *     against one 127.0.0.1 app: `--args` reaches `kovo.args`, `--dry-run` sends 0 requests and never settles,
 *     `--help` never reaches the kernel;
 *   - `/kovo-sdk`: every shared plane carries `kovo-sdk/`, the worker backend mounts it read-only with `KOVO_SDK`,
 *     the workspace seeds `kovo.d.ts` + `oracles/*.md`, and the unmounted read-only fallback serves the same table.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  KOVO_SDK_DOCS,
  kovoRunHelpOf,
  parseKovoRunArgv,
  renderProveRun,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderOracleDoc } from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { MOUNTS } from '../src/server/runtime/sandbox/mount-manifest.ts'
import {
  prepareRunSharedDir,
  resolveScratchMountArgs,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { proveReq } from './helpers/prove-render-req.ts'

const dirs: string[] = []
const fresh = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

describe('kovo-run --args / --dry-run grammar', () => {
  it('parses one JSON object for explore and prove; --dry-run is a valueless prove-only switch', () => {
    assert.deepEqual(parseKovoRunArgv(['--args', '{"base":"/v","n":2}']), {
      args: { base: '/v', n: 2 },
      dryRun: false,
      json: false,
      parentReceiptIds: [],
    })
    const prove = parseKovoRunArgv(['--prove', 'bola', '--dry-run', '--args={"k":[1]}'])
    const parsed = {
      prove: 'bola',
      args: { k: [1] },
      dryRun: true,
      json: false,
      parentReceiptIds: [],
    }
    assert.deepEqual(prove, parsed)
    for (const [argv, why] of [
      [['--args', '[1,2]'], /must be one JSON object.*an array/],
      [['--args', 'null'], /got null/],
      [['--args', '{bad'], /not valid JSON/],
      [['--prove', 'bola', '--dry-run=yes'], /--dry-run takes no value/],
      [['--dry-run'], /--dry-run is only valid with --prove/],
      [['--prove', 'bola', '--dry-run', '--dry-run'], /given twice/],
    ] as const) {
      const out = parseKovoRunArgv(argv)
      assert.equal(typeof out, 'string', argv.join(' '))
      assert.match(out as string, why)
    }
  })
})

describe('zero-LLM registry help', () => {
  it('kovo-run --help lists every registry route and renders in <5ms', () => {
    assert.equal(kovoRunHelpOf(['--prove', 'bola']), null, 'no --help flag: no help')
    const help = kovoRunHelpOf(['--help'])!
    assert.equal(help.exitCode, 0)
    for (const spec of ROUTE_ORACLE_SPECS) assert.ok(help.text.includes(spec.canonicalName))
    assert.match(help.text, /--dry-run: static contract checklist only .*never a required step/)
    assert.match(help.text, /\/kovo-sdk\/kovo\.d\.ts/)
    const runs = 50
    const t0 = performance.now()
    for (let i = 0; i < runs; i++) {
      kovoRunHelpOf(['--help'])
    }
    const perCall = (performance.now() - t0) / runs
    checkPerfBudget({
      file: import.meta.filename,
      name: 'help-render-per-call',
      ms: perCall,
      budgetMs: 5,
    })
  })

  it('oracles/<oracle>.md holds every mode contract + one-line recipe; any --help is the one global help', () => {
    const write = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'cross_tenant_write')!
    const doc = renderOracleDoc(write)
    assert.match(doc, /^# Oracle `cross_tenant_write`/)
    assert.match(doc, /- aliases: .*`singleton_subresource_write`/)
    for (const m of write.modes) {
      assert.ok(doc.includes(`## Mode \`${m.mode}\` (dialect \`${m.dialectId}\`)`), m.mode)
      assert.ok(doc.includes(`--prove cross_tenant_write --mode ${m.mode} | mint `), m.mode)
      assert.ok(doc.includes(m.exampleScript.split('\n')[1]!), 'example script rendered')
    }
    assert.match(doc, /roles victimSetup > beforeRead > probe > afterRead \? attackerBaseline/)
    const global = kovoRunHelpOf(['--help'])
    for (const argv of [
      ['--prove', 'bola', '--help'],
      ['--oracle', 'no_such_oracle', '-h'],
    ])
      assert.deepEqual(kovoRunHelpOf(argv), global, argv.join(' '))
  })
})

const rejection = (missing: readonly string[], reasonCode = 'missing_cross_tenant_probe') =>
  ({
    confirmed: false,
    oracle: 'bola',
    round: 1,
    reasonCode,
    expectedRoles: {
      settlement: 'tenancy',
      required: ['victimSetup', 'probe'],
      present: ['probe'],
      missing,
    },
  }) satisfies ProofScriptOutcome

describe('first-miss zero-turn recipe card', () => {
  it('carries the registry recipe on the first contract miss of an (oracle, mode) only', () => {
    const cards = new KovoRunRecipeCards()
    const req = proveReq('bola')
    const first = renderProveRun(req, rejection(['victimSetup']), cards)
    assert.equal(first.exitCode, 1)
    assert.match(
      first.recipe ?? '',
      /^kovo-run --prove cross_tenant_read --mode read \| mint victimCanary/,
    )
    assert.ok(first.text.split('\n').includes(`recipe: ${first.recipe}`))
    assert.equal(renderProveRun(req, rejection(['victimSetup']), cards).recipe, undefined)
    // No contract miss (all roles present): no card, even on a fresh session.
    assert.equal(renderProveRun(req, rejection([]), new KovoRunRecipeCards()).recipe, undefined)
  })

  it('renders a --dry-run as a ready / gaps checklist (exit 0 only when ready)', () => {
    const out = (reasonCode: string): ProofScriptOutcome => ({
      confirmed: false,
      oracle: 'bola',
      round: 1,
      failedStage: 'dry_run',
      reasonCode,
      hint: 'dry run: preflight passed; no round ran, no request sent\nmode read (tenancy_read): ...',
    })
    const req = proveReq('bola', { dryRun: true })
    const ready = renderProveRun(req, out('dry_run_ready'), new KovoRunRecipeCards())
    assert.equal(ready.exitCode, 0)
    assert.equal((JSON.parse(ready.text) as { ready: boolean }).ready, true)
    const gaps = renderProveRun(req, out('dry_run_contract_gaps'), new KovoRunRecipeCards())
    assert.equal(gaps.exitCode, 2, 'contract gaps are a preflight refusal: 0 requests sent')
    assert.match(gaps.recipe ?? '', /--prove cross_tenant_read --mode read/)
  })
})

describe('kovo-run output staging', () => {
  // pmr-9e795d555214: a staged artifact the model is never told about is hollow (an unnamed `runs/<n>.out` once
  // landed beside `last-run.out`). Every entry staging leaves in the scratch is named in the model-facing `bash` tool.
  it('stages only artifacts the bash tool surface names; the call result passes through unchanged', async () => {
    const root = fresh('kovo-run-stage-')
    const scratch = new WorkerScratch(root, undefined)
    const outs = [
      { exitCode: 0, text: 'one' },
      { exitCode: 1, text: 'two' },
    ]
    const counted: string[] = []
    const staged = await Promise.all(outs.map(o => scratch.stageKovoRun(o, n => counted.push(n))))
    assert.deepEqual(staged, outs)
    assert.deepEqual(counted, [])
    assert.ok(['one', 'two'].includes(readFileSync(join(root, 'last-run.out'), 'utf8')))
    const surface = CODING_SWARM_TOOLS.map(t => t.function.description).join('\n')
    const entries = readdirSync(root)
    assert.deepEqual(entries, ['last-run.out'])
    for (const entry of entries)
      assert.ok(surface.includes(entry), `${entry} is not named in the bash tool`)
  })
})

describe('worker loopback: real hosted runtime on 127.0.0.1', () => {
  let sends = 0
  let close: () => Promise<void> = async () => undefined
  let target = ''
  before(async () => {
    const srv = createServer((req, res) => {
      sends += 1
      req.resume()
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{"items":[]}')
      })
    })
    await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
    target = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    close = () => new Promise<void>(r => srv.close(() => r()))
  })
  after(() => close())

  it('--help never reaches the kernel, --args reaches kovo.args, --dry-run sends nothing', async () => {
    const rt = await createSeamScanRuntime({
      target,
      personas: {
        alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-1' } },
      },
    })
    const calls = [
      { command: 'kovo-run --oracle bola --help' },
      { command: `kovo-run --args '{"base":"/fixture-a"}'`, stdin: 'return kovo.args.base' },
      {
        command: 'kovo-run --prove bola --dry-run --args \'{"base":"/fixture-a"}\'',
        stdin: "await kovo.diff({ probe: () => kovo.http('alice', kovo.args.base + '/items/1') })",
      },
    ].map((args, i) => ({
      id: `c${i}`,
      type: 'function' as const,
      function: { name: 'bash', arguments: JSON.stringify(args) },
    }))
    const seen: string[][] = []
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req): Promise<SwarmLlmResponse> {
        seen.push(req.messages.map(m => JSON.stringify(m)))
        const first = seen.length === 1
        return {
          text: first ? 'probe' : 'done',
          toolCalls: first ? calls : [],
          finishReason: first ? 'tool_calls' : 'stop',
          usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
          model: 'mock',
        }
      },
    }
    try {
      await runMinimalCodingWorker({
        role: { kind: 'child', mode: 'verify', brief: '' } as const,
        rt,
        llm,
        board: new SwarmBoard(() => {}),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'repo:svc',
        target,
        sessionId: 's-w1',
        scratchDir: join(fresh('kovo-c48-cli-'), 'w1'),
        signal: new AbortController().signal,
        admitTurn: () => true,
        contextWindow: 32_000,
        toolOutputMaxBytes: 16_384,
      })
      const [helpOut, exploreOut, dryOut] = seen[1]!
        .slice(-3)
        .map(m => (JSON.parse(m) as { content: string }).content)
      assert.match(helpOut!, /^exit=0\nusage: kovo-run /)
      assert.match(exploreOut!, /return: "\/fixture-a"/)
      const sentByExplore = sends
      assert.equal(sentByExplore, 0, 'the explore script returned without a request')
      assert.match(dryOut!, /^exit=[02]\n/)
      const dry = JSON.parse(dryOut!.slice(dryOut!.indexOf('\n') + 1)) as {
        dryRun: boolean
        checklist: string[]
      }
      assert.equal(dry.dryRun, true)
      assert.match(dry.checklist[0]!, /no request sent/)
      assert.equal(sends, 0, '--dry-run sent no request')
      const counters = rt.counters()
      assert.equal(counters['kernel.prove_calls'] ?? 0, 0, 'a dry run is not a kernel prove call')
    } finally {
      await rt.dispose()
    }
  })
})

describe('read-only /kovo-sdk mount', () => {
  it('every shared plane carries kovo-sdk/ and the backend mounts it read-only with KOVO_SDK', () => {
    const root = fresh('kovo-c48-sdk-')
    const plane = prepareRunSharedDir({}, join(root, 'run_c48_0001'))
    try {
      const args = resolveScratchMountArgs({ sharedDir: plane.sharedDir }, {}, process.getgid!())
      const sdk = realpathSync(join(plane.sharedDir, 'kovo-sdk'))
      assert.equal(MOUNTS.sdk.target, '/kovo-sdk')
      assert.ok(
        args.includes(`type=bind,source=${sdk},target=/kovo-sdk,readonly`),
        JSON.stringify(args),
      )
      assert.ok(args.includes('KOVO_SDK=/kovo-sdk'))
      // A symlinked SDK dir fails closed instead of mounting an arbitrary host path.
      rmSync(sdk, { recursive: true })
      const elsewhere = fresh('kovo-c48-elsewhere-')
      symlinkSync(elsewhere, sdk)
      assert.throws(
        () => resolveScratchMountArgs({ sharedDir: plane.sharedDir }, {}, process.getgid!()),
        /real directory inside the shared plane/,
      )
      // A plane without an SDK dir mounts no /kovo-sdk.
      rmSync(sdk)
      const bare = resolveScratchMountArgs({ sharedDir: plane.sharedDir }, {}, process.getgid!())
      assert.ok(!bare.some(a => a.includes('/kovo-sdk')))
    } finally {
      plane.cleanup()
    }
  })

  it('the workspace seeds kovo.d.ts + oracles/*.md; the unmounted read-only fallback serves the same table', async () => {
    const root = fresh('kovo-c48-ws-')
    const sandbox = createSeamSandbox({
      pool: {
        acquire: async (_signal, mounts) => ({
          session: {
            shellExec: async req => {
              const run = spawnSync('bash', ['-c', req.command], {
                env: { PATH: process.env['PATH'] ?? '', KOVO_SHARED: mounts?.sharedDir ?? '' },
                encoding: 'utf8',
              })
              return {
                exitCode: run.status ?? 1,
                signal: run.signal,
                timedOut: false,
                durationMs: 0,
                totalBytes: run.stdout.length + run.stderr.length,
                stdout: run.stdout,
                stderr: run.stderr,
                truncated: false as const,
              }
            },
            close: async () => undefined,
          },
          release: async () => undefined,
        }),
      },
      bump: () => undefined,
      seedSharedPlane: () => undefined,
      runScratchDir: join(root, 'run_c48_0002'),
    })
    const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
    try {
      const sdkDir = join(ws.shared.hostDir, 'kovo-sdk')
      const docs = Object.keys(KOVO_SDK_DOCS)
      const nested = (d: string) => /^(examples|errors|oracles)\//.test(d)
      assert.deepEqual(docs.filter(d => !nested(d)).sort(), ['kovo.d.ts'])
      assert.ok(docs.includes('oracles/cross_tenant_read.md'))
      assert.ok(docs.includes('examples/index.md'))
      // Every `/kovo-sdk/errors/*` rejection card the shipped docs point at is in the one mounted table.
      for (const doc of Object.keys(KOVO_SDK_ERROR_DOCS)) assert.ok(docs.includes(doc), doc)
      assert.ok(docs.includes('errors/index.md'))
      for (const doc of docs)
        assert.equal(readFileSync(join(sdkDir, doc), 'utf8'), KOVO_SDK_DOCS[doc]!(), doc)
      assert.equal(readFileSync(join(sdkDir, 'kovo.d.ts'), 'utf8'), renderKovoSdkDts())
      const res = await ws.sandbox.execBash({
        command: 'cat "$KOVO_SHARED/kovo-sdk/oracles/cross_tenant_read.md"',
      })
      assert.match(res.stdout, /^# Oracle `cross_tenant_read`/)
    } finally {
      await ws.release()
      await sandbox.dispose()
    }

    const host = fresh('kovo-c48-ro-')
    mkdirSync(join(host, 'w1'))
    const unmounted = new WorkerScratch(join(host, 'w1'), undefined)
    const oracleDoc = '/kovo-sdk/oracles/cross_tenant_read.md'
    assert.equal(unmounted.servesHostSide(oracleDoc), true)
    const cat = await unmounted.readOnly(['cat', oracleDoc], null)
    assert.deepEqual(cat, { exitCode: 0, text: KOVO_SDK_DOCS['oracles/cross_tenant_read.md']!() })
    const ls = await unmounted.readOnly(['ls', '/kovo-sdk'], null)
    assert.deepEqual(ls, { exitCode: 0, text: 'errors\nexamples\nkovo.d.ts\noracles' })
    const card = await unmounted.readOnly(['cat', '/kovo-sdk/errors/index.md'], null)
    assert.deepEqual(card, { exitCode: 0, text: KOVO_SDK_ERROR_DOCS['errors/index.md']!() })
    const missing = await unmounted.readOnly(['cat', '/kovo-sdk/nope.md'], null)
    assert.equal(missing?.exitCode, 1)
  })
})
