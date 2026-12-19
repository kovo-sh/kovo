/**
 * Arena parity of the ONE in-process cell spine (`runCell` -> `createInProcessExecutionSeam`) against a loopback app:
 * `basic` + extra-header persona delivery through the vault and run broker, the fail-closed `profileFilter`, the
 * `observe` runtime hook, the token-telemetry summary read before disposal, the arena persona / OOB-broker / latency
 * adapters that feed `runCell`, and clean-twin Store / vault custody isolation.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import type { InProcessPersonaConfig } from '../src/server/app/in-process-execution-seam.ts'
import { runCell, type RunCellOptions, type RunCellResult } from '../src/server/app/run-cell.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import {
  ArenaUsageError,
  loadArenaPersonas,
  type ArenaPersonaSources,
} from '../scripts/lib/arena-cell-runtime.ts'
import { summarizeArenaLlmLatency } from '../scripts/lib/arena-llm-latency.ts'
import { createArenaOobBroker } from '../scripts/lib/arena-oob-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'

const BASIC_USER = `cell-user-${randomUUID().slice(0, 8)}`
const BASIC_PASS = `pw-${randomUUID()}`
const SLOT_VALUE = `slot-${randomUUID().slice(0, 8)}`
const VULN_TOKEN = `tok-vuln-${randomUUID()}`
const TWIN_TOKEN = `tok-twin-${randomUUID()}`

const INERT_PROFILE = {
  name: 'Cell-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-cell-inert',
  protocol: 'responses' as const,
  key: `sk-cell-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

const BASIC_PERSONA: InProcessPersonaConfig = {
  id: 'basic_reader',
  tenantId: 'org-basic',
  role: 'reader',
  privilegeTier: 'low',
  authKind: 'basic',
  secret: `${BASIC_USER}:${BASIC_PASS}`,
  extraHeaders: { 'X-Org-Slot': SLOT_VALUE },
}

let server: Server
let origin = ''
/** `<who> <slot|-> <path>` per request the loopback app received. */
const seen: string[] = []
const dirs: string[] = []

before(async () => {
  const basic = `Basic ${Buffer.from(`${BASIC_USER}:${BASIC_PASS}`).toString('base64')}`
  const byAuth = new Map([
    [basic, 'basic_reader'],
    [`Bearer ${VULN_TOKEN}`, 'vuln_owner'],
    [`Bearer ${TWIN_TOKEN}`, 'twin_owner'],
  ])
  server = createServer((req, res) => {
    const who = byAuth.get(req.headers.authorization ?? '') ?? 'anonymous'
    const slot = req.headers['x-org-slot']
    seen.push(`${who} ${typeof slot === 'string' ? slot : '-'} ${req.url}`)
    const ok = who !== 'anonymous'
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { id: who } : { error: 'unauthenticated' }))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => server.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(dir)
  return dir
}

/** Engine that sends one GET per declared persona over the run broker and reports the 2xx count. */
function probeEngine(personaIds: readonly string[], path: string): KovoEngine {
  return {
    id: 'parity-probe-engine',
    async run(rt, cfg) {
      let ok = 0
      for (const id of personaIds) {
        const res = await rt.broker.send(id, { method: 'GET', url: `${origin}${path}` })
        if (res.status === 200) ok += 1
      }
      return {
        engineId: 'parity-probe-engine',
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: ok,
        twoXxRate: personaIds.length > 0 ? ok / personaIds.length : 0,
        turnsUsed: 0,
        spendUsd: rt.telemetry.spendUsd(),
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
}

type CellOverrides = Partial<Pick<RunCellOptions, 'profileFilter' | 'observe'>>

/** One cell over its OWN Store (data dir) + app services, all released before the result returns. */
async function cellOn(
  dir: string,
  personas: readonly InProcessPersonaConfig[],
  engine: KovoEngine,
  extra: CellOverrides = {},
): Promise<RunCellResult> {
  const storage = new Store(dir)
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  const runtime = getAppRuntime({ dataDir: dir, store: storage })
  const broker = new RequestBroker({
    storage,
    canaryBroker: runtime.canaryBroker,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  try {
    return await runCell({
      storage,
      repo: { kind: 'blackbox' },
      llm: { kind: 'live' },
      services: {
        broker,
        personaAuth: new PersonaAuthManager(),
        canaryBroker: runtime.canaryBroker,
      },
      engine,
      target: origin,
      environment: 'local-lab',
      capabilityTier: 2,
      goal: 'Arena parity loopback cell',
      personas,
      budgetUsd: 1,
      maxDurationMs: 30_000,
      signal: new AbortController().signal,
      ...extra,
    })
  } finally {
    await runtime.dispose()
    storage.close()
  }
}

/** Every vault credential body persisted under a Store's data dir. */
function vaultBodies(dir: string): string {
  const credDir = join(dir, 'credentials')
  return readdirSync(credDir)
    .filter(f => f.startsWith('persona-'))
    .map(f => readFileSync(join(credDir, f), 'utf8'))
    .join('\n')
}

describe('runCell arena parity over the in-process seam', () => {
  it('delivers a basic + extra-header persona, applies observe after binding, and reports token telemetry', async () => {
    const observed: string[] = []
    const result = await cellOn(
      tempDir('arena-parity-basic-'),
      [BASIC_PERSONA],
      probeEngine([BASIC_PERSONA.id], '/basic'),
      {
        profileFilter: 'cell-inert',
        observe: rt => ({
          ...rt,
          broker: {
            ...rt.broker,
            send: (principalId, req) => {
              observed.push(principalId)
              return rt.broker.send(principalId, req)
            },
          },
        }),
      },
    )
    assert.equal(result.stopReason, 'completed', result.error ?? '')
    assert.equal(result.engine?.distinct2xxOps, 1, 'basic persona authenticates via the vault')
    assert.ok(seen.includes(`basic_reader ${SLOT_VALUE} /basic`), seen.join('\n'))
    assert.deepEqual(observed, ['basic_reader'], 'the engine ran on the observed runtime')
    assert.equal(result.hostCounters['seam.in_process.profiles_selected'], 1)
    assert.equal(result.hostCounters['seam.in_process.profile_filter_applied'], 1)
    // The inert profile never dials a provider: an explicit `unavailable` lookup, never a zero-filled summary.
    assert.deepEqual(result.tokenTelemetry, {
      kind: 'unavailable',
      runId: result.runId,
      reason: 'not_tracked',
    })
    assert.equal(result.hostCounters['seam.in_process.llm_telemetry_unavailable'], 1)
  })

  it('fails closed before any project exists on an unmatched profileFilter or a shadowing extra header', async () => {
    const dir = tempDir('arena-parity-filter-')
    await assert.rejects(
      cellOn(dir, [BASIC_PERSONA], probeEngine([], '/never'), { profileFilter: 'no-such-model' }),
      /matched 0 enabled model profiles/,
    )
    const shadowing: InProcessPersonaConfig = {
      ...BASIC_PERSONA,
      extraHeaders: { Authorization: 'Bearer smuggled' },
    }
    await assert.rejects(
      cellOn(dir, [shadowing], probeEngine([], '/never')),
      /basic_reader.*primary credential header/,
    )
    const storage = new Store(dir)
    try {
      assert.deepEqual(
        storage.listProjectsForTenant('default'),
        [],
        'no project, persona or run was created',
      )
    } finally {
      storage.close()
    }
    const credentials = existsSync(join(dir, 'credentials'))
      ? readdirSync(join(dir, 'credentials'))
      : []
    assert.deepEqual(
      credentials.filter(f => f.startsWith('persona-')),
      [],
      'no persona credential was written',
    )
    assert.ok(!seen.some(l => l.endsWith(' /never')))
  })

  it('isolates clean-twin persona custody: own persona file, own Store vault, shared map refused', async () => {
    const state = tempDir('arena-parity-state-')
    const personaFile = (target: string, id: string, token: string): void => {
      mkdirSync(join(state, target), { recursive: true })
      writeFileSync(
        join(state, target, 'personas.json'),
        JSON.stringify({
          origin,
          personas: {
            [id]: {
              authKind: 'bearer',
              secret: token,
              tenantRef: `org-${id}`,
              roleLabel: 'owner',
              privilegeTier: 'high',
            },
          },
        }),
      )
    }
    personaFile('app-vuln', 'vuln_owner', VULN_TOKEN)
    personaFile('app-twin', 'twin_owner', TWIN_TOKEN)
    const src = (isTwin: boolean, personasJson: string | null = null): ArenaPersonaSources => ({
      personasJson,
      personasDir: state,
      isTwin,
      targetUrl: origin,
    })
    // The production arena loader resolves each target's own persona file (twin isolation).
    assert.deepEqual(Object.keys(loadArenaPersonas('app-vuln', src(false))), ['vuln_owner'])
    assert.deepEqual(Object.keys(loadArenaPersonas('app-twin', src(true))), ['twin_owner'])
    const declared = (id: string, secret: string): InProcessPersonaConfig => ({
      id,
      tenantId: `org-${id}`,
      role: 'owner',
      privilegeTier: 'high',
      authKind: 'bearer',
      secret,
    })
    const vulnPersonas = [declared('vuln_owner', VULN_TOKEN)]
    const twinPersonas = [declared('twin_owner', TWIN_TOKEN)]
    // A twin without its own persona file never inherits a shared flat map.
    const shared = join(state, 'shared.json')
    writeFileSync(
      shared,
      JSON.stringify({ vuln_owner: { authKind: 'bearer', secret: VULN_TOKEN } }),
    )
    assert.throws(
      () => loadArenaPersonas('app-other-twin', src(true, shared)),
      (err: unknown) => err instanceof ArenaUsageError && /clean twin/.test(err.message),
    )

    const vulnDir = tempDir('arena-parity-vuln-')
    const twinDir = tempDir('arena-parity-twin-')
    const vuln = await cellOn(vulnDir, vulnPersonas, probeEngine(['vuln_owner'], '/vuln'))
    const twin = await cellOn(twinDir, twinPersonas, probeEngine(['twin_owner'], '/twin'))
    assert.equal(vuln.engine?.distinct2xxOps, 1, vuln.error ?? '')
    assert.equal(twin.engine?.distinct2xxOps, 1, twin.error ?? '')
    assert.notEqual(vuln.runId, twin.runId)
    assert.ok(seen.includes('twin_owner - /twin') && seen.includes('vuln_owner - /vuln'))
    assert.ok(!seen.some(l => l.endsWith(' /twin') && !l.startsWith('twin_owner ')))
    const twinVault = vaultBodies(twinDir)
    assert.ok(twinVault.includes(TWIN_TOKEN) && !twinVault.includes(VULN_TOKEN))
    assert.ok(!vaultBodies(vulnDir).includes(TWIN_TOKEN))
  })
})

describe('arena adapters feeding runCell', () => {
  it('reads latency counters under the canonical LLM_COUNTERS keys', () => {
    const summary = summarizeArenaLlmLatency([5, 15], {
      [LLM_COUNTERS.http429]: 2,
      [LLM_COUNTERS.retryWaitMs]: 700,
      [LLM_COUNTERS.refusals]: 1,
      [LLM_COUNTERS.emptyResponses]: 3,
      [LLM_FINISH_COUNTERS.content_filter]: 4,
      [LLM_FINISH_COUNTERS.length]: 5,
    })
    assert.deepEqual(
      [
        summary.rateLimit429Count,
        summary.governorWaitMs,
        summary.refusalCount,
        summary.emptyResponseCount,
        summary.contentFilterCount,
        summary.finishLengthCount,
      ],
      [2, 700, 1, 3, 4, 5],
    )
  })

  it('exposes the listening CanaryBroker for services.canaryBroker', async () => {
    const oob = await createArenaOobBroker({ local: true, env: { KOVO_CANARY_HOST: '127.0.0.1' } })
    try {
      assert.equal(oob.canaryBroker.listenerInfo().running, true)
      assert.match(
        oob.canaryBroker.listenerInfo().effectiveBaseUrl ?? '',
        /^http:\/\/127\.0\.0\.1:\d+/,
      )
    } finally {
      await oob.close()
    }
  })
})
