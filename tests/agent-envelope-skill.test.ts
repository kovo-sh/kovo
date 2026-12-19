import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { parseCliArgs } from '../scripts/lib/cli-args.ts'
import { emitAgentEnvelope } from '../src/server/app/cli/agent-envelope.ts'
import { runDoctorCli } from '../src/server/app/cli/doctor-cli.ts'
import { parseSeedCliArgs } from '../src/server/app/cli/seed-cli-args.ts'
import {
  AGENT_EXIT_CODES,
  type AgentEnvelopeInput,
  exitCodeForStatus,
  parseAgentEnvelope,
} from '../src/shared/agent-contract/index.ts'
import { withEnv } from './helpers/with-env.ts'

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
  const llms = readFileSync(new URL('../docs/llms.txt', import.meta.url), 'utf8')
  const install = readFileSync(new URL('../docs/llms-install.md', import.meta.url), 'utf8')

  it('docs/llms.txt is a short site index that links the install guide and the agent skill', t => {
    assert.ok(llms.startsWith('# Kovo\n'), 'llms.txt starts with the site title')
    assert.ok(llms.includes('(https://kovo.sh/llms-install.md)'), 'links the install guide')
    assert.ok(llms.includes('(https://kovo.sh/agent/SKILL.md)'), 'links the agent skill')
    assert.ok(
      skill.toString('utf8').includes('docs/llms-install.md'),
      'SKILL points at the install guide',
    )
    // Informational telemetry only (~4 bytes/token); there is no token cap.
    t.diagnostic(`agent guide: ${skill.length} bytes, ~${Math.ceil(skill.length / 4)} tokens`)
  })

  it('install guide walks the installer, the setup loop, resume, the lab loop and every setup step', () => {
    for (const snippet of [
      '## Source',
      '`<base>` = `https://raw.githubusercontent.com/kovo-sh/kovo/main`',
      'kovo/main/install/install.sh \\\n  | KOVO_INSTALL_REF=main sh',
      "$env:KOVO_INSTALL_REF = 'main'",
      'irm https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.ps1 | iex',
      '`~/.kovo`',
      'kovo setup --json',
      'kovo status --json',
      'kovo lab boot --json',
      '<repo>/.kovo/lab.compose.yml',
      'remediation[].command',
      'kovo mcp',
      'deepseek/deepseek-v4.1-flash-1017',
    ])
      assert.ok(install.includes(snippet), `missing ${snippet}`)
    for (const step of ['preflight', 'runtime', 'start', 'model_key', 'app', 'lab_boot', 'ready'])
      assert.ok(install.includes(`\`${step}\``), `missing setup step ${step}`)
    for (const status of [
      'ok',
      'needs_human',
      'env_missing',
      'lab_boot_failed',
      'usage',
      'error',
    ] as const)
      assert.match(
        install,
        new RegExp(`\\| \`${AGENT_EXIT_CODES[status]}\`\\s+\\| \`${status}\`\\s+\\|`),
        `setup status ${status}`,
      )
    const whatUserSees = install.match(/\*\*What the user will see:\*\*/g) ?? []
    assert.ok(whatUserSees.length >= 5, 'every step says what the user will see')
  })

  it('documents the first-run commands and every exit code of the shared algebra', () => {
    const text = skill.toString('utf8')
    for (const command of ['kovo doctor --json', 'kovo seed apply', 'kovo scan --local-lab'])
      assert.ok(text.includes(command), `missing ${command}`)
    for (const [status, code] of Object.entries(AGENT_EXIT_CODES))
      assert.match(
        text,
        new RegExp(`\\| \`${code}\`\\s+\\| \`${status}\`\\s+\\|`),
        `exit ${code} (${status})`,
      )
  })

  it('every documented kovo invocation parses through the real command parsers', async () => {
    const invocations = documentedInvocations(skill.toString('utf8'))
    assert.deepEqual(
      [...new Set(invocations.map(argv => argv[0]))].sort(),
      ['doctor', 'scan', 'seed'],
      'the guide documents exactly the commands this parser table covers',
    )
    for (const argv of invocations) await assertInvocationParses(argv)
  })
})

/** Sample values for the guide's `<placeholder>` tokens (origins are loopback; nothing is dialed). */
function placeholderValue(name: string): string {
  if (name.includes('origin')) return 'http://127.0.0.1:8080'
  if (name === 'n') return '1'
  return `placeholder-${name.replace(/[^a-z0-9]+/gi, '-')}`
}

/** argv (after `kovo`) of every `kovo ...` line in the guide's fenced `sh` blocks, env prefixes stripped. */
function documentedInvocations(markdown: string): string[][] {
  const out: string[][] = []
  for (const block of markdown.matchAll(/```sh\n([\s\S]*?)```/g)) {
    const joined = (block[1] ?? '').replace(/\\\n\s*/g, ' ')
    for (const line of joined.split('\n')) {
      const tokens = line
        .replace(/<([^>]+)>/g, (_, name: string) => placeholderValue(name))
        .trim()
        .split(/\s+/)
        .filter(Boolean)
      while (tokens.length && /^[A-Z_]+=/.test(tokens[0] ?? '')) tokens.shift()
      if (tokens[0] === 'kovo') out.push(tokens.slice(1))
    }
  }
  return out
}

async function assertInvocationParses(argv: readonly string[]): Promise<void> {
  const [command, ...rest] = argv
  const label = `kovo ${argv.join(' ')}`
  const sink = { secrets: [], stdout: { write: () => true } }
  const signal = new AbortController().signal
  const now = () => 1_000
  switch (command) {
    case 'scan': {
      using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      assert.equal(parseCliArgs(argv).command, 'scan', label)
      return
    }
    case 'seed':
      assert.doesNotThrow(() => parseSeedCliArgs(rest), label)
      return
    case 'doctor': {
      const env = await runDoctorCli(rest, { probes: [], sink, signal, now, probeTimeoutMs: 1_000 })
      assert.notEqual(env.status, 'usage', label)
      return
    }
    default:
      assert.fail(`${label}: not a real kovo command`)
  }
}
