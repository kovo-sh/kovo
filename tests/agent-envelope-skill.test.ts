import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { emitAgentEnvelope } from '../src/server/app/cli/agent-envelope.ts'
import {
  AGENT_EXIT_CODES,
  type AgentEnvelopeInput,
  exitCodeForStatus,
  parseAgentEnvelope,
} from '../src/shared/agent-contract/index.ts'

// Synthetic, fixture-only values (never real credentials).
const ANTHROPIC_KEY = `sk-ant-api03-${'A1b2C3d4'.repeat(6)}`
const OPENROUTER_KEY = `sk-or-v1-${'0f1e2d3c'.repeat(8)}`
const GITHUB_PAT = `ghp_${'Zx9Yw8Vu7T'.repeat(4)}`
const BEARER = `Bearer ${'opaqueSess10n'.repeat(3)}`
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.c2lnbmF0dXJlLWZpeHR1cmU'
const VAULT_SECRET = 'vault-plain-Qm7rT2kd9Lp'
const SESSION_COOKIE = 'sid-fixture-8Hk2mQ0zPw'
const TENANCY_CANARY = `kovo_tc_${'3fa9'.repeat(8)}`
const READBACK_CANARY = `kovo_rb_${'b7c1'.repeat(6)}`

const RAW_VALUES = [
  ANTHROPIC_KEY,
  OPENROUTER_KEY,
  GITHUB_PAT,
  BEARER.slice('Bearer '.length),
  JWT,
  VAULT_SECRET,
  SESSION_COOKIE,
  TENANCY_CANARY,
  READBACK_CANARY,
]

function capture(): { chunks: string[]; stdout: { write(chunk: string): boolean } } {
  const chunks: string[] = []
  return {
    chunks,
    stdout: {
      write(chunk: string) {
        chunks.push(chunk)
        return true
      },
    },
  }
}

const secrets = [
  { value: VAULT_SECRET, placeholder: '[redacted:vault]' },
  { value: SESSION_COOKIE, placeholder: '[redacted:session]' },
]

function leakyInput(): AgentEnvelopeInput {
  return {
    command: 'scan',
    status: 'findings_or_reproduced',
    data: {
      model: { provider: 'openrouter', key: OPENROUTER_KEY, note: `fallback ${ANTHROPIC_KEY}` },
      apiKey: GITHUB_PAT,
      probe: { header: `Authorization: ${BEARER}`, jwt: JWT },
      persona: {
        label: 'tenant-a member',
        vaultEcho: `stored ${VAULT_SECRET}`,
        cookie: SESSION_COOKIE,
      },
      findings: [{ evidence: `body echoed ${TENANCY_CANARY} and id_${READBACK_CANARY}` }],
      [TENANCY_CANARY]: 'canary used as a key',
      count: 3,
      ok: false,
    },
    warnings: [{ code: 'model_fallback', message: `fell back from ${ANTHROPIC_KEY}` }],
    remediation: [
      {
        code: 'rotate_session',
        message: `session ${SESSION_COOKIE} expired`,
        command: `kovo auth capture --json # was ${BEARER}`,
      },
    ],
    telemetry: { durationMs: 1234, runId: `run-${TENANCY_CANARY}` },
  }
}

describe('emitAgentEnvelope redaction', () => {
  it('emits one valid envelope line with zero synthetic keys, tokens, vault secrets, or host canaries', () => {
    const out = capture()
    const envelope = emitAgentEnvelope(leakyInput(), { secrets, stdout: out.stdout })

    assert.equal(out.chunks.length, 1)
    const line = out.chunks[0]!
    assert.ok(line.endsWith('\n'))
    assert.equal(line.indexOf('\n'), line.length - 1, 'exactly one JSON line')
    for (const raw of RAW_VALUES) assert.ok(!line.includes(raw), `leaked ${raw.slice(0, 12)}…`)
    assert.ok(
      !line.includes('kovo_tc_') && !line.includes('kovo_rb_'),
      'no host marker prefix survives',
    )

    const parsed = parseAgentEnvelope(JSON.parse(line))
    assert.deepEqual(parsed, envelope)
    assert.ok(line.includes('[redacted:host_marker]'))
    assert.ok(
      line.includes('stored [redacted:vault]'),
      'exact vault secret uses its host placeholder',
    )
  })

  it('keeps closed-grammar fields and non-secret data verbatim', () => {
    const out = capture()
    const envelope = emitAgentEnvelope(leakyInput(), { secrets, stdout: out.stdout })

    assert.equal(envelope.schemaVersion, 'kovo.agent/v1')
    assert.equal(envelope.command, 'scan')
    assert.equal(envelope.status, 'findings_or_reproduced')
    assert.equal(envelope.exitCode, exitCodeForStatus('findings_or_reproduced'))
    assert.equal(envelope.telemetry.durationMs, 1234)
    assert.deepEqual(
      envelope.warnings.map(w => w.code),
      ['model_fallback'],
    )
    assert.equal(envelope.remediation[0]!.code, 'rotate_session')
    const data = envelope.data as Record<string, unknown>
    assert.equal(data.count, 3)
    assert.equal(data.ok, false)
    assert.equal((data.persona as Record<string, unknown>).label, 'tenant-a member')
    assert.equal((data.model as Record<string, unknown>).provider, 'openrouter')
  })

  it('fails closed and writes nothing when scrubbing breaks a closed-grammar field', () => {
    const out = capture()
    const input: AgentEnvelopeInput = {
      ...leakyInput(),
      warnings: [{ code: TENANCY_CANARY, message: 'canary-shaped code' }],
    }
    assert.throws(() => emitAgentEnvelope(input, { secrets, stdout: out.stdout }))
    assert.equal(out.chunks.length, 0)
  })
})

describe('agent setup guide', () => {
  const skill = readFileSync(new URL('../docs/agent/SKILL.md', import.meta.url))
  const llms = readFileSync(new URL('../docs/llms.txt', import.meta.url))

  it('docs/llms.txt is byte-identical to docs/agent/SKILL.md', t => {
    assert.ok(
      skill.equals(llms),
      'docs/llms.txt must be a byte-identical copy of docs/agent/SKILL.md',
    )
    // Informational telemetry only (~4 bytes/token); there is no token cap.
    t.diagnostic(`agent guide: ${skill.length} bytes, ~${Math.ceil(skill.length / 4)} tokens`)
  })

  it('documents the first-run commands and every exit code of the shared algebra', () => {
    const text = skill.toString('utf8')
    for (const command of [
      'kovo doctor --json',
      'kovo lab up --allow-local-lab --json',
      'kovo seed apply',
      'kovo scan --lab <id> --json',
      'kovo retest --wait --json',
      'kovo auth capture --json',
    ])
      assert.ok(text.includes(command), `missing ${command}`)
    for (const [status, code] of Object.entries(AGENT_EXIT_CODES))
      assert.match(
        text,
        new RegExp(`\\| \`${code}\`\\s+\\| \`${status}\`\\s+\\|`),
        `exit ${code} (${status})`,
      )
  })
})
