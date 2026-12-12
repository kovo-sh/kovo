/**
 * Agent-contract CLI subcommands (`kovo doctor --json`, `kovo auth capture <url>`, `kovo retest --wait`): each prints
 * exactly one `kovo.agent/v1` envelope whose `exitCode` is the process exit code (< 5s, `$0`, no model port).
 *
 * The retest cases run the real `retestReplaySpec` over a real `RequestBroker` against a 127.0.0.1 lab that moved to
 * a new ephemeral port: the recorded (logical) origin is dead and the grant-scoped loopback remap dials the physical
 * one. Vulnerable -> `reproduced` (2), patched -> `fixed` (0), lab down -> `inconclusive` (7); a refutation without a
 * passing control leg is never reported `fixed`, and a remap bound to another origin is refused before any egress.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  type AuthCaptureBrowserPort,
  detectAuthCaptureDisplay,
  runAuthCaptureCli,
} from '../src/server/app/cli/auth-capture-cli.ts'
import {
  createDoctorProbes,
  type DoctorProbe,
  runDoctorCli,
} from '../src/server/app/cli/doctor-cli.ts'
import { runRetestCli, type RetestCliPorts } from '../src/server/app/cli/retest-cli.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { createGrantLoopbackOriginRemap } from '../src/server/boundary/transport/broker-origin-remap.ts'
import type { WorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import {
  retestReplaySpec,
  type RetestReplayResult,
} from '../src/server/verify/replay/replay-verifier.ts'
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

// ------------------------------------------------------------------------------------------------ auth capture

describe('kovo auth capture', () => {
  test('display detection: CI / no DISPLAY / SSH are headless; X11, Wayland, and desktops are interactive', () => {
    assert.equal(detectAuthCaptureDisplay({}, 'linux').kind, 'headless')
    assert.equal(detectAuthCaptureDisplay({ DISPLAY: ':0', CI: 'true' }, 'linux').kind, 'headless')
    assert.equal(detectAuthCaptureDisplay({ SSH_CONNECTION: '1 2 3 4' }, 'darwin').kind, 'headless')
    assert.deepEqual(detectAuthCaptureDisplay({ DISPLAY: ':0' }, 'linux'), {
      kind: 'interactive',
      via: 'x11',
    })
    assert.deepEqual(detectAuthCaptureDisplay({ WAYLAND_DISPLAY: 'wayland-1' }, 'linux'), {
      kind: 'interactive',
      via: 'wayland',
    })
    assert.equal(detectAuthCaptureDisplay({}, 'darwin').kind, 'interactive')
  })

  test('headless -> needs_human (3) without launching a browser or writing a file', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-capture-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    let launched = 0
    const out = capture()
    const env = await runAuthCaptureCli(['capture', 'https://app.example.test/login', '--json'], {
      display: detectAuthCaptureDisplay({}, 'linux'),
      browser: {
        capture: async () => (launched++, { storageState: { cookies: [], origins: [] } }),
      },
      credentialsDir: join(dir, 'credentials'),
      signal: new AbortController().signal,
      sink: { secrets: [], stdout: out.stdout },
      now: clock(),
    })
    assert.deepEqual([env.status, env.exitCode], ['needs_human', 3])
    assert.deepEqual(onlyEnvelope(out.lines), env)
    assert.equal(launched, 0)
    assert.equal(existsSync(join(dir, 'credentials')), false)
    assert.equal(env.remediation[0]?.command, 'kovo auth capture https://app.example.test --json')
  })

  test('interactive capture stores a mode-0600 session; the envelope never carries the cookie value', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-capture-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const cookieValue = `sess-${randomUUID()}`
    const browser: AuthCaptureBrowserPort = {
      capture: async ({ targetUrl }) => {
        assert.equal(targetUrl, 'https://app.example.test/login')
        return {
          storageState: {
            cookies: [
              {
                name: 'sid',
                value: cookieValue,
                domain: 'app.example.test',
                path: '/',
                expires: -1,
                httpOnly: true,
                secure: true,
                sameSite: 'Lax',
              },
            ],
            origins: [],
          },
        }
      },
    }
    const out = capture()
    const env = await runAuthCaptureCli(['capture', 'https://app.example.test/login'], {
      display: { kind: 'interactive', via: 'x11' },
      browser,
      credentialsDir: join(dir, 'credentials'),
      signal: new AbortController().signal,
      sink: { secrets: [], stdout: out.stdout },
      now: clock(),
    })
    assert.deepEqual([env.status, env.exitCode], ['ok', 0])
    const data = env.data as { sessionPath: string; cookies: number }
    assert.equal(data.cookies, 1)
    assert.equal(statSync(data.sessionPath).mode & 0o777, 0o600)
    assert.equal(statSync(join(dir, 'credentials')).mode & 0o777, 0o700)
    assert.ok(!out.lines.join('').includes(cookieValue))
  })

  test('a capture that ends with no session -> needs_human and nothing is written; a browser error is surfaced', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-capture-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const base = {
      display: { kind: 'interactive', via: 'wayland' } as const,
      credentialsDir: join(dir, 'credentials'),
      signal: new AbortController().signal,
      now: clock(),
    }
    const empty = capture()
    const none = await runAuthCaptureCli(['capture', 'http://127.0.0.1:5173/'], {
      ...base,
      browser: { capture: async () => ({ storageState: { cookies: [], origins: [] } }) },
      sink: { secrets: [], stdout: empty.stdout },
    })
    assert.equal(none.status, 'needs_human')
    assert.deepEqual(
      none.warnings.map(w => w.code),
      ['no_session_captured'],
    )
    assert.equal(existsSync(base.credentialsDir) ? readdirSync(base.credentialsDir).length : 0, 0)

    const crashed = capture()
    const err = await runAuthCaptureCli(['capture', 'http://127.0.0.1:5173/'], {
      ...base,
      browser: {
        capture: async () => {
          throw new Error('chromium exited')
        },
      },
      sink: { secrets: [], stdout: crashed.stdout },
    })
    assert.deepEqual([err.status, err.exitCode], ['error', 1])
    assert.match(err.warnings[0]?.message ?? '', /chromium exited/)
  })
})

// ------------------------------------------------------------------------------------------------ retest

// Script body only routes host-minted handles; the host owns every operand value.
const PROOF_SCRIPT = `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.base), role: 'baseline' });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.trueArm) });
  await kovo.http('anonymous', { method: 'GET', url: '/rows?id=' + encodeURIComponent(bp.falseArm) });
`

/** An origin nothing listens on any more: the lab's recorded port before it restarted. */
async function deadOrigin(t: test.TestContext): Promise<string> {
  const listener = await listenDisposable(t, (_req, res) => void res.writeHead(404).end(), {
    host: '127.0.0.1',
  })
  await listener.close()
  return listener.origin
}

async function restartedLab(t: test.TestContext) {
  const state = { patched: false }
  const listener = await listenDisposable(
    t,
    (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      if (url.pathname !== '/rows') return void res.writeHead(404).end()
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

function retestResult(
  verdict: RetestReplayResult['verdict'],
  controlPassed: boolean,
): RetestReplayResult {
  return {
    verdict,
    replay: {
      verdict:
        verdict === 'reproduced' ? 'confirmed' : verdict === 'fixed' ? 'dismissed' : 'inconclusive',
      outcome: {
        confirmed: verdict === 'reproduced',
        controlPassed,
        observed: verdict,
        expected: 'x',
        reason: 'r',
      },
      exchangeIds: [],
      exchanges: [],
      evidencePayload: {
        controlLeg: { passed: controlPassed, answered: controlPassed ? 1 : 0, exchanges: 1 },
      },
      evidenceSha256: 'a'.repeat(64),
    },
  }
}

describe('kovo retest --wait', () => {
  const portsFor = (
    out: ReturnType<typeof capture>,
    over: Partial<RetestCliPorts> & Pick<RetestCliPorts, 'retest'>,
  ): RetestCliPorts => ({
    artifactOrigin: async () => null,
    signal: new AbortController().signal,
    sink: { secrets: [], stdout: out.stdout },
    now: clock(),
    ...over,
  })

  test('$0 replay onto a restarted lab: reproduced (2) -> fixed (0) -> lab down inconclusive (7)', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const logical = await deadOrigin(t)
    const lab = await restartedLab(t)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-cli-'))
    const storage = new Store(join(dir, 'data'))
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage, {
      seeds: [logical],
      environment: 'local-lab',
    })
    const grant: Grant = {
      origin: logical,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === logical,
      audit: () => undefined,
      personas: new Map([['alice', persona(logical)]]),
    }
    const findingId = randomUUID()
    const artifact = buildPersistedProveArtifact({
      proof: {
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: PROOF_SCRIPT,
        hypothesis: 'embedded equality',
      },
      targetOrigin: logical,
      personas: provePersonasOfGrant(grant),
      createdAt: Date.now(),
    })
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
    const remaps: (string | null)[] = []
    const run = async () => {
      const out = capture()
      const envelope = await runRetestCli(
        [
          '--run',
          runId,
          '--finding',
          findingId,
          '--wait',
          '--lab-origin',
          `${lab.origin}/`,
          '--json',
        ],
        portsFor(out, {
          artifactOrigin: async () => logical,
          retest: async req => {
            remaps.push(req.originRemap?.physicalOrigin ?? null)
            return retestReplaySpec({
              spec: { kind: 'http_chain', origin: logical, steps: [] },
              broker: new RequestBroker({ rejectUnauthorized: false }),
              backend: {} as WorkerBackend,
              grant: { ...grant, ...(req.originRemap ? { originRemap: req.originRemap } : {}) },
              signal: AbortSignal.any([req.signal, AbortSignal.timeout(4_000)]),
              storage,
              runId: req.runId,
              findingId: req.findingId,
            })
          },
        }),
      )
      assert.deepEqual(onlyEnvelope(out.lines), envelope)
      return envelope
    }

    const reproduced = await run()
    assert.deepEqual(
      [reproduced.status, reproduced.exitCode],
      ['findings_or_reproduced', 2],
      JSON.stringify(reproduced),
    )
    const data = reproduced.data as Record<string, unknown>
    assert.equal(data.llmCalls, 0)
    assert.deepEqual(data.originRemap, { logicalOrigin: logical, physicalOrigin: lab.origin })
    assert.deepEqual(reproduced.telemetry.runId, runId)

    lab.state.patched = true
    const fixed = await run()
    assert.deepEqual([fixed.status, fixed.exitCode], ['ok', 0], JSON.stringify(fixed))
    const leg = (fixed.data as { controlLeg: { passed: boolean; answered: number } }).controlLeg
    assert.equal(leg.passed, true)
    assert.ok(leg.answered >= 3)

    await lab.close()
    const down = await run()
    assert.deepEqual([down.status, down.exitCode], ['inconclusive', 7], JSON.stringify(down))
    assert.deepEqual(remaps, [lab.origin, lab.origin, lab.origin])
  })

  test('a remap bound to a different origin is refused before any egress', async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    t.after(() => env[Symbol.dispose]())
    const recorded = await deadOrigin(t)
    const lab = await restartedLab(t)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-cli-'))
    const storage = new Store(join(dir, 'data'))
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage, {
      seeds: [recorded],
      environment: 'local-lab',
    })
    const audits: string[] = []
    const other = await deadOrigin(t)
    const grant: Grant = {
      origin: recorded,
      tier: 2,
      allowLocalLab: true,
      canRead: o => o === recorded,
      audit: (kind, o) => void (kind === 'denied' && audits.push(o)),
      personas: new Map([['alice', persona(recorded)]]),
      originRemap: createGrantLoopbackOriginRemap({
        logicalOrigin: other,
        physicalOrigin: lab.origin,
      }),
    }
    const findingId = randomUUID()
    const artifact = buildPersistedProveArtifact({
      proof: {
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script: PROOF_SCRIPT,
        hypothesis: 'h',
      },
      targetOrigin: recorded,
      personas: provePersonasOfGrant(grant),
      createdAt: Date.now(),
    })
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
    const res = await retestReplaySpec({
      spec: { kind: 'http_chain', origin: recorded, steps: [] },
      broker: new RequestBroker({ rejectUnauthorized: false }),
      backend: {} as WorkerBackend,
      grant,
      signal: AbortSignal.timeout(4_000),
      storage,
      runId,
      findingId,
    })
    assert.equal(res.verdict, 'inconclusive')
    assert.equal(res.replay.evidencePayload.reasonCode, 'origin_remap_unbound')
    assert.equal(res.replay.exchanges.length, 0)
    assert.deepEqual(audits, [other])
  })

  test('control leg: a fixed refutation without an answered hop is inconclusive (7), never fixed', async () => {
    const out = capture()
    const env = await runRetestCli(
      ['--run', 'r1', '--finding', 'f1', '--wait'],
      portsFor(out, { retest: async () => retestResult('fixed', false) }),
    )
    assert.deepEqual([env.status, env.exitCode], ['inconclusive', 7])
    assert.equal((env.data as { reasonCode: string }).reasonCode, 'control_leg_unverified')
    assert.deepEqual(
      env.warnings.map(w => w.code),
      ['control_leg_unverified'],
    )
  })

  test('usage: --wait is required; a non-loopback lab origin is refused (8); no artifact is inconclusive at $0', async () => {
    let retests = 0
    const retest = async () => (retests++, retestResult('fixed', true))
    const noWait = capture()
    const a = await runRetestCli(['--run', 'r1', '--finding', 'f1'], portsFor(noWait, { retest }))
    assert.deepEqual([a.status, a.exitCode], ['usage', 8])

    const remote = capture()
    const b = await runRetestCli(
      ['--run', 'r1', '--finding', 'f1', '--wait', '--lab-origin', 'https://lab.example.test:8443'],
      portsFor(remote, { retest, artifactOrigin: async () => 'http://127.0.0.1:5173' }),
    )
    assert.deepEqual([b.status, b.exitCode], ['usage', 8])
    assert.deepEqual(
      b.warnings.map(w => w.code),
      ['origin_remap_refused'],
    )

    const legacy = capture()
    const c = await runRetestCli(
      ['--run', 'r1', '--finding', 'f1', '--wait', '--lab-origin', 'http://127.0.0.1:6000'],
      portsFor(legacy, { retest }),
    )
    assert.deepEqual([c.status, c.exitCode], ['inconclusive', 7])
    assert.equal(retests, 0)
  })
})
