/**
 * `kovo.agent/v1` structured JSON envelope (c58 M1): the single machine-readable result shape every agent-facing
 * `kovo` command prints. The envelope is closed (`.strict()` at every level) and its `exitCode` is derived from
 * `command` and `status` through the shared exit algebra, so the two can never disagree.
 */
import { z } from 'zod'
import { agentExitCodeSchema, agentExitStatusSchema, exitCodeFor } from './exit-codes.ts'
import type { AgentExitStatus } from './exit-codes.ts'

export const AGENT_SCHEMA_VERSION = 'kovo.agent/v1'

/** Stable machine code (`snake_case`) an agent can branch on; the human message is advisory. */
const machineCode = z.string().regex(/^[a-z][a-z0-9_]*$/, 'code must be snake_case')

const warningSchema = z.strictObject({ code: machineCode, message: z.string().min(1) })

/** One remediation step; `command` is an exact `kovo ...` invocation when the fix is mechanical, else `null`. */
const remediationSchema = z.strictObject({
  code: machineCode,
  message: z.string().min(1),
  command: z.string().min(1).nullable(),
})

const telemetrySchema = z.strictObject({
  durationMs: z.int().nonnegative(),
  runId: z.string().min(1).nullable(),
})

/** Envelope schema over a command-specific `data` schema (JSON-serializable by default). */
export function agentEnvelopeSchema<TData extends z.ZodType>(data: TData) {
  return z
    .strictObject({
      schemaVersion: z.literal(AGENT_SCHEMA_VERSION),
      command: z.string().min(1),
      status: agentExitStatusSchema,
      exitCode: agentExitCodeSchema,
      data,
      warnings: z.array(warningSchema),
      remediation: z.array(remediationSchema),
      telemetry: telemetrySchema,
    })
    .superRefine((envelope, ctx) => {
      const expected = exitCodeFor(envelope.command, envelope.status)
      if (envelope.exitCode !== expected) {
        ctx.addIssue({
          code: 'custom',
          path: ['exitCode'],
          message: `exitCode ${envelope.exitCode} disagrees with status '${envelope.status}' of ${envelope.command} (expected ${expected})`,
        })
      }
    })
}

const jsonEnvelopeSchema = agentEnvelopeSchema(z.json())

export type AgentEnvelope = z.output<typeof jsonEnvelopeSchema>
export type AgentWarning = z.output<typeof warningSchema>
export type AgentRemediation = z.output<typeof remediationSchema>
export type AgentTelemetry = z.output<typeof telemetrySchema>

export interface AgentEnvelopeInput {
  readonly command: string
  readonly status: AgentExitStatus
  readonly data: AgentEnvelope['data']
  readonly warnings: readonly AgentWarning[]
  readonly remediation: readonly AgentRemediation[]
  readonly telemetry: AgentTelemetry
}

/** Build + validate an envelope; `exitCode` is always derived from `command` and `status`. Throws on a malformed input. */
export function buildAgentEnvelope(input: AgentEnvelopeInput): AgentEnvelope {
  return jsonEnvelopeSchema.parse({
    schemaVersion: AGENT_SCHEMA_VERSION,
    command: input.command,
    status: input.status,
    exitCode: exitCodeFor(input.command, input.status),
    data: input.data,
    warnings: input.warnings,
    remediation: input.remediation,
    telemetry: input.telemetry,
  })
}

/** Parse an untrusted envelope (e.g. a child `kovo` process's stdout JSON). */
export function parseAgentEnvelope(value: unknown): AgentEnvelope {
  return jsonEnvelopeSchema.parse(value)
}
