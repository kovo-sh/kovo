import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadKovoConfig } from '../src/server/app/config/index.ts'
import { AppRuntime } from '../src/server/app-runtime.ts'
import {
  grantAllowsLocalLab,
  readRuntimeConfig,
  resolveSafetyConfig,
  TARGET_LOAD_ENV_KEYS,
} from '../src/server/core/config/index.ts'
import { resolveKovoDataDir } from '../src/server/core/config/kovo-paths.ts'
import type { ConfigKeyKind } from '../src/server/core/config/schema.ts'
import {
  isLocalLabEnabled,
  isPortAllowed,
  RequestAdmissionEngine,
} from '../src/server/boundary/transport/request-admission.ts'
import {
  resolveBrokerPerOriginConcurrencyCap,
  resolveTargetLoadPolicy,
  TARGET_LOAD_POLICY_ENV_KEYS,
} from '../src/server/target-load-policy.ts'
import { withEnv } from './helpers/with-env.ts'

describe('KovoConfig schema', () => {
  it('loadKovoConfig builds a typed config from an injected env', () => {
    const config = loadKovoConfig({
      KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: '1',
      KOVO_ALLOWED_PORTS: '8443, 99999, x, 3000',
      KOVO_DATA_DIR: '/data',
      KOVO_BROKER_LOOPBACK_IN_FLIGHT: ' 12 ',
      KOVO_PHASE0_ORIGIN_CONCURRENCY: 'nope',
    })
    assert.deepEqual(config.safety, {
      allowLoopbackSlackWebhook: true,
      allowedPorts: [8443, 3000],
      dataDir: '/data',
      dockerHost: null,
    })
    assert.deepEqual(config.operational.targetLoad, {
      loopbackOriginMaxInFlight: 12,
      phase0OriginConcurrency: null,
    })
  })

  it('carries only fields with live production readers (no telemetry / NODE_ENV duplicates)', () => {
    const config = loadKovoConfig({ KOVO_TELEMETRY: '0', DO_NOT_TRACK: '1', NODE_ENV: 'test' })
    assert.deepEqual(Object.keys(config), ['safety', 'operational'])
    assert.deepEqual(Object.keys(config.operational), ['targetLoad'])
    assert.deepEqual(
      config,
      loadKovoConfig({}),
      'telemetry / NODE_ENV keys stay owned by telemetry.ts',
    )
  })

  it('target-load knobs keep per-knob legacy parse semantics', () => {
    const { targetLoad } = loadKovoConfig({
      KOVO_PHASE0_BROWSER_CONCURRENCY: '3abc',
      KOVO_BROKER_LOOPBACK_IN_FLIGHT: '1e1',
      KOVO_PHASE_B_CONCURRENCY: '  ',
      KOVO_WORKER_CONCURRENCY: '5',
    }).operational
    assert.deepEqual(targetLoad, {
      loopbackOriginMaxInFlight: 10,
      phase0BrowserConcurrency: 3,
      phaseBConcurrency: null,
      workerConcurrency: 5,
    })
    const lanes = resolveTargetLoadPolicy({
      env: { KOVO_PHASE_B_CONCURRENCY: '  ', KOVO_WORKER_CONCURRENCY: '5' },
    }).lanes
    assert.equal(
      lanes.phaseBConcurrencyOverride,
      null,
      'a set-but-blank Phase-B key blocks the worker fallback',
    )
  })

  it('defaults are fail-closed for an empty env', () => {
    const config = loadKovoConfig({})
    assert.equal(config.safety.allowLoopbackSlackWebhook, false)
    for (const [raw, allowed] of [
      ['1', true],
      ['true', false],
      ['yes', false],
    ] as const) {
      const { safety } = loadKovoConfig({ KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: raw })
      assert.equal(safety.allowLoopbackSlackWebhook, allowed)
    }
    assert.deepEqual(config.safety.allowedPorts, [])
    assert.equal(
      config.safety.dataDir,
      resolveKovoDataDir({}),
      'dataDir default comes from kovo-paths',
    )
    assert.equal(config.safety.dockerHost, null)
    assert.deepEqual(config.operational.targetLoad, {})
  })

  it('is deeply frozen', () => {
    const config = loadKovoConfig({ KOVO_ALLOWED_PORTS: '8080' })
    for (const node of [
      config,
      config.safety,
      config.safety.allowedPorts,
      config.operational,
      config.operational.targetLoad,
    ]) {
      assert.ok(Object.isFrozen(node))
    }
    assert.throws(() => {
      ;(config.safety as { allowLoopbackSlackWebhook: boolean }).allowLoopbackSlackWebhook = true
    }, TypeError)
    assert.throws(() => {
      ;(config.safety.allowedPorts as number[]).push(1)
    }, TypeError)
  })

  it('admits only operational / safety key kinds (no pipeline flags)', () => {
    const allowed: readonly ConfigKeyKind[] = ['operational', 'safety']
    // @ts-expect-error — 'pipeline' is not a ConfigKeyKind (ZERO-FEATURE-FLAGS).
    const forbidden: ConfigKeyKind = 'pipeline'
    assert.equal(allowed.includes(forbidden), false)
    assert.equal(TARGET_LOAD_POLICY_ENV_KEYS, TARGET_LOAD_ENV_KEYS)
  })

  it('AppRuntime loads the frozen config once at the composition root', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-rt-'))
    using _env = withEnv({
      KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: '1',
      KOVO_DATA_DIR: dataDir,
    })
    const runtime = new AppRuntime({ maintenance: false })
    try {
      assert.equal(runtime.config.safety.allowLoopbackSlackWebhook, true)
      assert.ok(Object.isFrozen(runtime.config) && Object.isFrozen(runtime.config.safety))
      assert.equal(runtime.config.safety.dataDir, dataDir)
      assert.equal(runtime.dataDir, dataDir, 'dataDir defaults to config.safety.dataDir')
      using _off = withEnv({ KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: undefined })
      assert.equal(
        runtime.config.safety.allowLoopbackSlackWebhook,
        true,
        'config is a boot-time snapshot',
      )
      assert.equal(
        readRuntimeConfig().safety.allowLoopbackSlackWebhook,
        false,
        'lower layers keep reading the live env',
      )
    } finally {
      await runtime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})

describe('canonical parsers', () => {
  it('safety flags accept exactly "1"', () => {
    const allow = (raw: string | undefined) =>
      resolveSafetyConfig({ KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: raw }).allowLoopbackSlackWebhook
    assert.equal(allow('1'), true)
    for (const raw of [undefined, '', '0', 'true', 'yes', 'on', ' 1', '1 '])
      assert.equal(allow(raw), false, String(raw))
  })

  it('clamped target-load knobs keep the fallback on blank / invalid / below-min input', () => {
    const inFlight = (raw: string) =>
      resolveBrokerPerOriginConcurrencyCap({ KOVO_BROKER_LOOPBACK_IN_FLIGHT: raw })
    for (const raw of ['  ', 'NaN', '0', '1']) assert.equal(inFlight(raw), 24, raw)
    assert.equal(inFlight('4.9'), 4)
    assert.equal(inFlight('500'), 32)
  })

  it('port lists drop out-of-range and non-integer entries', () => {
    const ports = (raw: string | undefined) =>
      resolveSafetyConfig({ KOVO_ALLOWED_PORTS: raw }).allowedPorts
    assert.deepEqual(ports('80,0,65535,65536,1.5, 22 '), [80, 65535, 22])
    assert.deepEqual(ports(undefined), [])
  })
})

describe('local-lab gate routes through core/config', () => {
  const labGrant = { allowLocalLab: true }

  it('a grant that asks for local-lab gets it with no process opt-in', () => {
    for (const raw of [undefined, '0', '1']) {
      using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: raw })
      assert.equal(grantAllowsLocalLab(labGrant), true, String(raw))
      assert.equal(isLocalLabEnabled(labGrant), true, String(raw))
      assert.equal(grantAllowsLocalLab(labGrant, { KOVO_ALLOW_LOCAL_LAB: raw }), true, String(raw))
    }
  })

  it('a grant that does not ask for local-lab is refused, whatever the env holds', () => {
    for (const env of [{}, { KOVO_ALLOW_LOCAL_LAB: '1' }]) {
      for (const grant of [{ allowLocalLab: false }, {}]) {
        assert.equal(grantAllowsLocalLab(grant, env), false)
        assert.equal(isLocalLabEnabled(grant, env), false)
      }
      assert.equal(grantAllowsLocalLab(undefined, env), false)
    }
  })

  it('RequestAdmissionEngine admits a lab container name only under a local-lab grant', () => {
    // An exact granted loopback-literal origin is admitted without local-lab by design, so this is a container alias.
    const origin = 'http://lab-web:3000'
    const grant = { origin, tier: 3 as const, canRead: (o: string) => o === origin }
    const request = { origin, method: 'GET', pathAndQuery: '/health' }
    for (const env of [{}, { KOVO_ALLOW_LOCAL_LAB: '1' }]) {
      const engine = new RequestAdmissionEngine({ env })
      assert.equal(engine.admit(request, { ...grant, allowLocalLab: true }).allowed, true)
      assert.equal(engine.admit(request, { ...grant, allowLocalLab: false }).allowed, false)
    }
  })

  it('operator-approved ports come from the canonical port parser', () => {
    assert.equal(isPortAllowed('8443', 'https:', undefined, { KOVO_ALLOWED_PORTS: '8443' }), true)
    assert.equal(isPortAllowed('8443', 'https:', undefined, { KOVO_ALLOWED_PORTS: '8443x' }), false)
  })
})

describe('target-load policy reads knobs through core/config', () => {
  it('falls back to the live env and prefers an injected env', () => {
    withEnv({ KOVO_BROKER_LOOPBACK_IN_FLIGHT: '9' }, () => {
      assert.equal(resolveBrokerPerOriginConcurrencyCap(), 9)
      assert.equal(
        resolveBrokerPerOriginConcurrencyCap({ KOVO_BROKER_LOOPBACK_IN_FLIGHT: '11' }),
        11,
      )
    })
    withEnv({ KOVO_BROKER_LOOPBACK_IN_FLIGHT: undefined }, () => {
      assert.equal(resolveBrokerPerOriginConcurrencyCap(), 24)
    })
  })
})

describe('AppRuntime config does not leak into lower layers', () => {
  it('a running AppRuntime leaves live env mutations visible to lower layers', async () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-config-nobind-'))
    const runtime = new AppRuntime({ dataDir, maintenance: false })
    try {
      withEnv({ KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: '1' }, () => {
        assert.equal(readRuntimeConfig().safety.allowLoopbackSlackWebhook, true)
      })
      withEnv({ KOVO_TEST_ALLOW_LOOPBACK_SLACK_WEBHOOK: undefined }, () => {
        assert.equal(readRuntimeConfig().safety.allowLoopbackSlackWebhook, false)
      })
    } finally {
      await runtime.dispose()
      rmSync(dataDir, { recursive: true, force: true })
    }
  })
})
