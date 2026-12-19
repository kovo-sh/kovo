/**
 * Agent-contract CLI subcommands (`kovo doctor --json`): each prints exactly one `kovo.agent/v1` envelope whose
 * `exitCode` is the process exit code (< 5s, `$0`, no model port).
 *
 * The Verify-Fix retest case runs the real `retestReplaySpec` over a real `RequestBroker` against a 127.0.0.1 lab:
 * vulnerable -> `reproduced`, patched -> `fixed` with a passing control leg, every hop 5xx or lab down -> `inconclusive`,
 * never `fixed`.
 *
 * pmr-7d3cc7dfd932 / pmr-aed10f69668d: the dispatcher never routes a command whose host port is an always-throwing
 * stub (R1 hollow wiring), so `retest` / `auth` are not agent commands until a real port backs them.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { dispatchAgentCli } from '../src/server/app/cli/cli-dispatch.ts'
import {
  createDoctorProbes,
  type DoctorProbe,
  runDoctorCli,
} from '../src/server/app/cli/doctor-cli.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { retestReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { parseAgentEnvelope } from '../src/shared/agent-contract/index.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

function capture() {
  const lines: string[] = []
  return { lines, stdout: { write: (chunk: string) => void lines.push(chunk) } }
}

/** The single stdout line, re-parsed through the shared contract. */
function onlyEnvelope(lines: readonly string[]) {
  assert.equal(lines.length, 1)
  return parseAgentEnvelope(JSON.parse(lines[0] ?? ''))
}

const clock = () => {
  let t = 1_000
  return () => (t += 5)
}

// ------------------------------------------------------------------------------------------------ doctor

describe('kovo doctor --json', () => {
  const probe = (code: string, required: boolean, run: DoctorProbe['run']): DoctorProbe => ({
    code,
    required,
    run,
  })

  test('all required checks pass -> ok (0); a failing optional check is a warning with its remediation', async () => {
    const out = capture()
    const env = await runDoctorCli(['--json'], {
      probes: [
        probe('container_engine', true, async () => ({ status: 'pass', detail: 'engine 27.1' })),
        probe('local_lab_opt_in', false, async () => ({
          status: 'warn',
          detail: 'refused',
          remediation: 'Set KOVO_ALLOW_LOCAL_LAB=1.',
          command: null,
        })),
      ],
      probeTimeoutMs: 1_000,
      signal: new AbortController().signal,
      now: clock(),
      sink: { secrets: [], stdout: out.stdout },
    })
    assert.deepEqual([env.status, env.exitCode], ['ok', 0])
    assert.deepEqual(onlyEnvelope(out.lines), env)
    assert.deepEqual(
      env.warnings.map(w => w.code),
      ['local_lab_opt_in'],
    )
    assert.deepEqual(env.remediation, [
      { code: 'local_lab_opt_in', message: 'Set KOVO_ALLOW_LOCAL_LAB=1.', command: null },
    ])
  })

  test('a required failure or timeout -> env_missing (4); a hung probe is reported timeout, never pass', async () => {
    const out = capture()
    const env = await runDoctorCli([], {
      probes: [
        probe('container_engine', true, () => new Promise(() => undefined)),
        probe('data_dir', true, async () => {
          throw new Error('EACCES')
        }),
      ],
      probeTimeoutMs: 40,
      signal: new AbortController().signal,
      now: clock(),
      sink: { secrets: [], stdout: out.stdout },
    })
    assert.deepEqual([env.status, env.exitCode], ['env_missing', 4])
    const checks = (env.data as { checks: { code: string; status: string }[] }).checks
    assert.deepEqual(
      checks.map(c => [c.code, c.status]),
      [
        ['container_engine', 'timeout'],
        ['data_dir', 'fail'],
      ],
    )
  })

  test('default probes: engine CLI, writable data dir, local-lab opt-in, and .kovo/lab-boot.json schema', async () => {
    const out = capture()
    const probes = createDoctorProbes({
      env: { KOVO_DATA_DIR: '/data/kovo', KOVO_ALLOW_LOCAL_LAB: '1' },
      repoDir: '/repo',
      readText: async path =>
        path === '/repo/.kovo/lab-boot.json' ? '{"schemaVersion":"kovo.lab-boot/v1"}' : null,
      dirWritable: async dir => dir === '/data/kovo',
      containerEngine: async args => ({ exitCode: args[0] === 'info' ? 0 : 1, stdout: '27.1.0\n' }),
    })
    const env = await runDoctorCli(['--json'], {
      probes,
      probeTimeoutMs: 1_000,
      signal: new AbortController().signal,
      now: clock(),
      sink: { secrets: [], stdout: out.stdout },
    })
    assert.equal(env.status, 'ok')
    const checks = (env.data as { checks: { code: string; status: string }[] }).checks
    assert.deepEqual(
      checks.map(c => [c.code, c.status]),
      [
        ['container_engine', 'pass'],
        ['data_dir', 'pass'],
        ['local_lab_opt_in', 'pass'],
        ['lab_boot_spec', 'fail'],
      ],
    )
    assert.deepEqual(
      env.warnings.map(w => w.code),
      ['lab_boot_spec'],
    )
  })

  test('a missing .kovo/lab-boot.json is optional: pass, no warning promising a boot path (pmr-26b4937bdd98)', async () => {
    const probes = createDoctorProbes({
      env: {},
      repoDir: '/repo',
      readText: async () => null,
      dirWritable: async () => true,
      containerEngine: async () => ({ exitCode: 0, stdout: '27.1.0\n' }),
    })
    const probe = probes.find(p => p.code === 'lab_boot_spec')
    assert.ok(probe)
    const finding = await probe.run(new AbortController().signal)
    assert.equal(finding.status, 'pass')
    assert.equal('remediation' in finding, false)
  })

  test('an unknown flag is a usage error (8)', async () => {
    const out = capture()
    const env = await runDoctorCli(['--bogus'], {
      probes: [],
      probeTimeoutMs: 1_000,
      signal: new AbortController().signal,
      now: clock(),
      sink: { secrets: [], stdout: out.stdout },
    })
    assert.deepEqual([env.status, env.exitCode], ['usage', 8])
  })
})

// ------------------------------------------------------------------------------------------------ Verify-Fix retest

// Script body only routes host-minted handles; the host owns every operand value.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

async function loopbackLab(t: test.TestContext) {
  const state = { patched: false, unavailable: false }
  const listener = await listenDisposable(
    t,
    (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (url.pathname !== '/rows') return void res.writeHead(404).end()
      if (state.unavailable) return void res.writeHead(503).end()
      const raw = url.searchParams.get('id') ?? ''
      // Vulnerable: the filter evaluates an equality embedded in the parameter. Patched: the id is a bound literal.
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const matches = state.patched ? raw === '1' : !eq || Number(eq[1]) === Number(eq[2])
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: matches ? [{ id: 1, label: 'alpha-record' }] : [] }))
    },
    { host: '127.0.0.1' },
  )
  return { origin: listener.origin, state, close: () => listener.close() }
}

function persona(origin: string): ResolvedPersona {
  return {
    id: 'p-alice',
    handle: 'alice',
    roleLabel: 'member',
    tenantRef: 'org-a',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: 'Authorization',
    secret: 'Bearer tok-alice',
    canaryMarkers: [],
  }
}

describe('Verify-Fix prove-artifact retest', () => {
  test('$0 replay: reproduced -> fixed (passing control leg) -> lab down inconclusive, never fixed', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const lab = await loopbackLab(t)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-'))
    const storage = new Store(join(dir, 'data'))
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage, {
      seeds: [lab.origin],
      environment: 'local-lab',
    })
    const grant: Grant = {
      origin: lab.origin,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === lab.origin,
      audit: () => undefined,
      personas: new Map([['alice', persona(lab.origin)]]),
    }
    const findingId = randomUUID()
    const artifact = buildPersistedProveArtifact({
      proof: {
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: PROOF_SCRIPT,
        hypothesis: 'embedded equality',
      },
      targetOrigin: lab.origin,
      personas: provePersonasOfGrant(grant),
      createdAt: Date.now(),
    })
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
    const retest = () =>
      retestReplaySpec({
        spec: { kind: 'http_chain', origin: lab.origin, steps: [] },
        broker: new RequestBroker({ rejectUnauthorized: false }),
        backend: {} as WorkerBackend,
        grant,
        signal: AbortSignal.timeout(4_000),
        storage,
        runId,
        findingId,
      })
    const controlLeg = (res: Awaited<ReturnType<typeof retest>>) =>
      res.replay.evidencePayload.controlLeg as { passed: boolean; answered: number }

    const reproduced = await retest()
    assert.equal(
      reproduced.verdict,
      'reproduced',
      JSON.stringify(reproduced.replay.evidencePayload),
    )

    lab.state.patched = true
    const fixed = await retest()
    assert.equal(fixed.verdict, 'fixed', JSON.stringify(fixed.replay.evidencePayload))
    assert.equal(fixed.replay.outcome.controlPassed, true)
    assert.equal(controlLeg(fixed).passed, true)
    assert.ok(controlLeg(fixed).answered >= 3)

    // Every hop a 5xx: an outage is never a fix.
    lab.state.unavailable = true
    const unanswered = await retest()
    assert.equal(
      unanswered.verdict,
      'inconclusive',
      JSON.stringify(unanswered.replay.evidencePayload),
    )
    assert.equal(unanswered.replay.outcome.controlPassed, false)

    await lab.close()
    const down = await retest()
    assert.equal(down.verdict, 'inconclusive', JSON.stringify(down.replay.evidencePayload))
    assert.equal(down.replay.outcome.controlPassed, false)
  })
})

// ------------------------------------------------------------------------------------------------ R1 guard

const CLI_DIR = fileURLToPath(new URL('../src/server/app/cli/', import.meta.url))

/** Object-literal members (`port: async () => { throw ... }`) whose function body can only throw. */
function alwaysThrowingPortStubs(file: string, source: string): string[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const hits: string[] = []
  const throwsOnly = (
    fn: ts.ArrowFunction | ts.FunctionExpression | ts.MethodDeclaration,
  ): boolean =>
    fn.body !== undefined &&
    ts.isBlock(fn.body) &&
    fn.body.statements.length > 0 &&
    fn.body.statements.every(st => ts.isThrowStatement(st))
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      for (const member of node.properties) {
        const fn = ts.isPropertyAssignment(member)
          ? member.initializer
          : ts.isMethodDeclaration(member)
            ? member
            : undefined
        if (
          fn &&
          (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) || ts.isMethodDeclaration(fn)) &&
          throwsOnly(fn)
        ) {
          const { line } = sf.getLineAndCharacterOfPosition(member.getStart(sf))
          hits.push(`${file}:${line + 1} ${member.name?.getText(sf) ?? '?'}`)
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

describe('agent CLI composition root: no hollow ports (R1)', () => {
  test('no CLI module binds a host port to an always-throwing stub', () => {
    const stubs = readdirSync(CLI_DIR)
      .filter(f => f.endsWith('.ts'))
      .flatMap(f => alwaysThrowingPortStubs(f, readFileSync(join(CLI_DIR, f), 'utf8')))
    assert.deepEqual(stubs, [])
    // The detector itself flags the shape the c58 cutover shipped.
    const hollow = `run({ retest: async () => { throw new Error('not wired') }, capture() { throw new Error('x') } })`
    assert.deepEqual(alwaysThrowingPortStubs('fixture.ts', hollow), [
      'fixture.ts:1 retest',
      'fixture.ts:1 capture',
    ])
  })

  test('retest / auth are not routed agent commands while no real host port backs them', async () => {
    const io = { stdout: { write: () => true }, signal: new AbortController().signal }
    assert.equal(
      await dispatchAgentCli(['retest', '--run', 'r1', '--finding', 'f1', '--wait'], io),
      null,
    )
    assert.equal(await dispatchAgentCli(['auth', 'capture', 'http://127.0.0.1:9'], io), null)
  })
})
