/**
 * `kovo.agent/v1` shared agent contract (`src/shared/agent-contract/`): bijective `0..9` exit algebra preserving the
 * `kovo scan --fail-on` `0` / `2` CI contract, closed JSON envelope, and closed `.kovo/lab-boot.json` spec + lock
 * schemas (`.strict()` rejection of unknown / privileged fields, root uid/gid rejection, `managed | attached`
 * exhaustiveness), plus `shared`-layer purity of the module's import graph.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extractResolvedImports, loadResolverConfig } from '../scripts/lib/ts-imports.ts'
import {
  AGENT_EXIT_CODES,
  AGENT_SCHEMA_VERSION,
  agentEnvelopeSchema,
  buildAgentEnvelope,
  exitCodeForStatus,
  LAB_BOOT_LOCK_VERSION,
  LAB_BOOT_SPEC_VERSION,
  labBootLockSchema,
  labBootSpecSchema,
  parseAgentEnvelope,
  statusForExitCode,
} from '../src/shared/agent-contract/index.ts'
import type {
  AgentExitStatus,
  LabBootMode,
  LabBootSpec,
} from '../src/shared/agent-contract/index.ts'
import { assertNever } from '../src/shared/run-status.ts'
import { z } from 'zod'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CONTRACT_DIR = 'src/shared/agent-contract'

const managed = {
  schemaVersion: LAB_BOOT_SPEC_VERSION,
  mode: 'managed',
  build: { context: '.' },
  appPort: 3000,
  ready: { path: '/healthz' },
} as const

const attached = {
  schemaVersion: LAB_BOOT_SPEC_VERSION,
  mode: 'attached',
  origin: 'http://127.0.0.1:8080',
  ready: { path: '/' },
} as const

const DIGEST = 'a'.repeat(64)

const managedLock = {
  schemaVersion: LAB_BOOT_LOCK_VERSION,
  mode: 'managed',
  specSha256: DIGEST,
  imageDigest: `sha256:${DIGEST}`,
  buildEgress: 'none',
  appPort: 3000,
  user: { uid: 1000, gid: 1000 },
} as const

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
const modesAreClosed: Equal<LabBootMode, 'managed' | 'attached'> = true

/** Compile-time exhaustiveness: a third mode without a case here fails `tsc` at `assertNever`. */
function describeLab(spec: LabBootSpec): string {
  switch (spec.mode) {
    case 'managed':
      return `managed:${spec.build.context}:${spec.appPort}`
    case 'attached':
      return `attached:${spec.origin}`
    default:
      return assertNever(spec, 'Unhandled lab boot mode')
  }
}

describe('agent exit algebra', () => {
  test('is a bijection over 0..9 that keeps the scan --fail-on 0 / 1 / 2 contract', () => {
    const codes = Object.values(AGENT_EXIT_CODES).toSorted((a, b) => a - b)
    assert.deepEqual(codes, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
    assert.equal(AGENT_EXIT_CODES.ok, 0)
    assert.equal(AGENT_EXIT_CODES.error, 1)
    assert.equal(AGENT_EXIT_CODES.findings_or_reproduced, 2)
    for (const status of Object.keys(AGENT_EXIT_CODES) as AgentExitStatus[]) {
      assert.equal(statusForExitCode(exitCodeForStatus(status)), status)
    }
    assert.equal(statusForExitCode(10), null)
    assert.equal(statusForExitCode(-1), null)
  })
})

describe('kovo.agent/v1 envelope', () => {
  const base = {
    command: 'scan',
    data: { findings: 3 },
    warnings: [{ code: 'partial_coverage', message: 'two routes skipped' }],
    remediation: [
      { code: 'raise_budget', message: 'increase the budget', command: 'kovo scan --budget 2' },
    ],
    telemetry: { durationMs: 1200, runId: 'run_1' },
  }

  test('derives exitCode from status and round-trips through parse', () => {
    const envelope = buildAgentEnvelope({ ...base, status: 'findings_or_reproduced' })
    assert.equal(envelope.schemaVersion, AGENT_SCHEMA_VERSION)
    assert.equal(envelope.exitCode, 2)
    assert.deepEqual(parseAgentEnvelope(JSON.parse(JSON.stringify(envelope))), envelope)
  })

  test('rejects a status / exitCode disagreement, unknown keys, and a foreign schemaVersion', () => {
    const envelope = buildAgentEnvelope({ ...base, status: 'ok' })
    assert.throws(
      () => parseAgentEnvelope({ ...envelope, exitCode: 2 }),
      /disagrees with status 'ok'/,
    )
    assert.throws(() => parseAgentEnvelope({ ...envelope, debug: true }))
    assert.throws(() =>
      parseAgentEnvelope({ ...envelope, telemetry: { ...envelope.telemetry, tokens: 9 } }),
    )
    assert.throws(() =>
      parseAgentEnvelope({ ...envelope, warnings: [{ code: 'Bad Code', message: 'x' }] }),
    )
    assert.throws(() => parseAgentEnvelope({ ...envelope, schemaVersion: 'kovo.agent/v2' }))
  })

  test('a command-specific data schema is enforced', () => {
    const scanEnvelope = agentEnvelopeSchema(z.strictObject({ findings: z.int().nonnegative() }))
    const envelope = buildAgentEnvelope({ ...base, status: 'ok' })
    assert.equal(scanEnvelope.parse(envelope).data.findings, 3)
    assert.throws(() => scanEnvelope.parse({ ...envelope, data: { findings: -1 } }))
  })
})

describe('.kovo/lab-boot.json spec', () => {
  test('managed defaults: buildEgress none, Dockerfile, no user', () => {
    const spec = labBootSpecSchema.parse(managed)
    assert.equal(spec.mode, 'managed')
    if (spec.mode !== 'managed') return
    assert.equal(spec.buildEgress, 'none')
    assert.equal(spec.build.dockerfile, 'Dockerfile')
    assert.equal(spec.user, undefined)
    assert.equal(
      labBootSpecSchema.parse({ ...managed, buildEgress: 'egress_proxy' }).mode,
      'managed',
    )
    assert.throws(() => labBootSpecSchema.parse({ ...managed, buildEgress: 'host' }))
  })

  test('strict objects reject privileged / host-bind / socket / secret / unknown fields at every level', () => {
    const widened: Array<Record<string, unknown>> = [
      { ...managed, privileged: true },
      { ...managed, capAdd: ['NET_ADMIN'] },
      { ...managed, volumes: ['/var/run/docker.sock:/var/run/docker.sock'] },
      { ...managed, network: 'host' },
      { ...managed, hostPort: 80 },
      { ...managed, env: { API_KEY: 'x' } },
      { ...managed, secrets: ['token'] },
      { ...managed, build: { context: '.', args: { TOKEN: 'x' } } },
      { ...managed, ready: { path: '/', port: 9 } },
      { ...managed, user: { uid: 1000, gid: 1000, groups: [0] } },
      { ...attached, headers: { authorization: 'x' } },
    ]
    for (const input of widened)
      assert.throws(() => labBootSpecSchema.parse(input), JSON.stringify(input))
  })

  test('uid / gid 0 (root) and non-integer ids are rejected; non-root ids pass', () => {
    assert.throws(() => labBootSpecSchema.parse({ ...managed, user: { uid: 0, gid: 1000 } }))
    assert.throws(() => labBootSpecSchema.parse({ ...managed, user: { uid: 1000, gid: 0 } }))
    assert.throws(() => labBootSpecSchema.parse({ ...managed, user: { uid: -1, gid: 1000 } }))
    assert.throws(() => labBootSpecSchema.parse({ ...managed, user: { uid: 1.5, gid: 1000 } }))
    assert.throws(() => labBootSpecSchema.parse({ ...managed, user: { uid: 1000 } }))
    const spec = labBootSpecSchema.parse({ ...managed, user: { uid: 1000, gid: 1000 } })
    assert.deepEqual(spec.mode === 'managed' ? spec.user : null, { uid: 1000, gid: 1000 })
  })

  test('build paths cannot escape the repo', () => {
    for (const context of ['/', '/srv/app', '..', 'app/../../etc', 'a//b', 'a\\b', '']) {
      assert.throws(() => labBootSpecSchema.parse({ ...managed, build: { context } }), context)
    }
    assert.throws(() =>
      labBootSpecSchema.parse({ ...managed, build: { context: '.', dockerfile: '/Dockerfile' } }),
    )
    assert.equal(
      labBootSpecSchema.parse({ ...managed, build: { context: 'services/api' } }).mode,
      'managed',
    )
  })

  test('attached origin must be a bare http(s) origin', () => {
    assert.equal(labBootSpecSchema.parse(attached).mode, 'attached')
    assert.equal(
      labBootSpecSchema.parse({ ...attached, origin: 'https://app.test' }).mode,
      'attached',
    )
    for (const origin of [
      'http://127.0.0.1:8080/app',
      'http://a.test/',
      'file:///etc/passwd',
      'ws://a.test',
      'nope',
    ]) {
      assert.throws(() => labBootSpecSchema.parse({ ...attached, origin }), origin)
    }
    assert.throws(() => labBootSpecSchema.parse({ ...attached, ready: { path: '//evil.test/' } }))
  })

  test('managed | attached union is closed and exhaustive', () => {
    assert.equal(modesAreClosed, true)
    const modes = labBootSpecSchema.options.map(option => option.shape.mode.value)
    assert.deepEqual(modes.toSorted(), ['attached', 'managed'])
    assert.deepEqual(
      labBootLockSchema.options.map(option => option.shape.mode.value).toSorted(),
      modes.toSorted(),
    )
    for (const mode of ['compose', 'privileged', 'host', undefined]) {
      assert.throws(() => labBootSpecSchema.parse({ ...managed, mode }), String(mode))
    }
    assert.equal(describeLab(labBootSpecSchema.parse(managed)), 'managed:.:3000')
    assert.equal(describeLab(labBootSpecSchema.parse(attached)), 'attached:http://127.0.0.1:8080')
    assert.throws(() => labBootSpecSchema.parse({ ...attached, schemaVersion: 'kovo.lab-boot/v0' }))
  })
})

describe('LabBootLock', () => {
  test('pins resolved digests and an effective non-root user', () => {
    assert.equal(labBootLockSchema.parse(managedLock).mode, 'managed')
    assert.equal(
      labBootLockSchema.parse({
        schemaVersion: LAB_BOOT_LOCK_VERSION,
        mode: 'attached',
        specSha256: DIGEST,
        origin: 'http://127.0.0.1:8080',
      }).mode,
      'attached',
    )
    const { user: _user, ...withoutUser } = managedLock
    assert.throws(() => labBootLockSchema.parse(withoutUser))
    assert.throws(() => labBootLockSchema.parse({ ...managedLock, user: { uid: 0, gid: 0 } }))
    assert.throws(() => labBootLockSchema.parse({ ...managedLock, imageDigest: DIGEST }))
    assert.throws(() => labBootLockSchema.parse({ ...managedLock, specSha256: 'A'.repeat(64) }))
    assert.throws(() => labBootLockSchema.parse({ ...managedLock, privileged: true }))
    assert.throws(() => labBootLockSchema.parse({ ...managedLock, buildEgress: undefined }))
  })
})

describe('shared-layer purity', () => {
  test('agent-contract imports only zod and src/shared/** (no node builtins, no server code)', () => {
    const config = loadResolverConfig(ROOT)
    const files = readdirSync(join(ROOT, CONTRACT_DIR)).filter(name => name.endsWith('.ts'))
    assert.deepEqual(files.toSorted(), ['envelope.ts', 'exit-codes.ts', 'index.ts', 'lab-boot.ts'])
    for (const name of files) {
      for (const edge of extractResolvedImports(`${CONTRACT_DIR}/${name}`, config)) {
        assert.equal(edge.isNodeBuiltin, false, `${name} imports node builtin ${edge.specifier}`)
        const ok = edge.isLocal
          ? edge.resolved?.startsWith('src/shared/') === true
          : edge.specifier === 'zod'
        assert.ok(ok, `${name} imports ${edge.specifier} (${edge.resolved ?? 'package'})`)
      }
    }
  })
})
