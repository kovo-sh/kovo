/**
 * Kernel host ports (C31 K2): the narrow boundary shapes `host-fact-log.ts` consumes, so the confirmation kernel
 * never type-imports `boundary/egress/sanitizer.ts` or `boundary/transport/broker.ts`.
 *
 * Single authoritative definitions (kernel-manifest member, so kernel files may value-import it):
 * `KernelEgressChannel` (re-exported as `EgressChannel` by the sanitizer), `WireCredentialProvenance` (re-exported by
 * the broker), and the `VERIFY_RPC_*` container wire names (re-exported by `verify-claims.ts` and
 * `core/ports/runtime-and-boundary.ts`). The request/exchange ports stay structural subsets of the broker shapes;
 * `tests/kernel-confirmed-verdict-and-factlog-custody.test.ts` pins that fit.
 */

/** Container mount point of the per-session verify RPC directory. */
export const VERIFY_RPC_CONTAINER_DIR = '/kovo-rpc'
/** Unix socket file name inside the verify RPC directory. */
export const VERIFY_RPC_SOCKET_NAME = 'verify.sock'
/** Bearer token file name inside the verify RPC directory. */
export const VERIFY_RPC_TOKEN_NAME = 'token'
/** Verification context file name inside the verify RPC directory. */
export const VERIFY_RPC_CONTEXT_NAME = 'context.json'
/** Env var naming the container-side verify RPC socket path. */
export const VERIFY_RPC_SOCKET_ENV = 'KOVO_RPC_SOCKET'
/** Env var naming the container-side verify RPC token file. */
export const VERIFY_RPC_TOKEN_ENV = 'KOVO_RPC_TOKEN_FILE'
/** Env var naming the container-side verify RPC context file. */
export const VERIFY_RPC_CONTEXT_ENV = 'KOVO_RPC_CONTEXT_FILE'

export type KernelEgressChannel =
  | 'llm_context'
  | 'llm_tool_args'
  | 'worker_rpc'
  | 'browser_result'
  | 'storage_log'
  | 'export'

/** The two redaction primitives the Plane-2 worker view needs from the host egress sanitizer. */
export interface EgressSanitizerPort {
  redactText(text: string, channel: KernelEgressChannel): string
  sanitizeHttpHeaders(
    headers: Record<string, string>,
    channel: KernelEgressChannel,
  ): Record<string, string>
}

export type WireCredentialSource =
  | 'none'
  | 'persona_vault'
  | 'session_jar'
  | 'caller_self_minted'
  | 'ephemeral_observed'
  | 'persona_and_jar'

/**
 * H-14: Non-secret wire credential provenance emitted by `RequestBroker` so proof-kernel
 * callers can verify true wire authentication (header/cookie names & auth sources only,
 * NEVER secret values).
 */
export interface WireCredentialProvenance {
  /** Whether any authentication header or cookie was transmitted on the wire. */
  authenticated: boolean
  /** Primary auth source summary for the final hop. */
  source: WireCredentialSource
  /** Distinct contributing credential sources on the wire. */
  sources: Array<
    'persona_vault' | 'session_jar' | 'caller_self_minted' | 'ephemeral_observed' | 'csrf_bind'
  >
  /** Declared persona handle if persona credentials were transmitted on the final hop. */
  personaHandle: string | null
  /** Session jar label attached to this exchange, if any. */
  session: string | null
  /** Lowercased names of auth-bearing headers actually transmitted on the wire (never values). */
  headerNames: string[]
  /** Sorted names of cookies actually transmitted on the wire (names only, never values). */
  cookieNames: string[]
  /** Sorted names of cookies contributed by the Persona Vault (names only). */
  vaultCookieNames: string[]
  /** Sorted names of cookies contributed by the Session Jar (names only). */
  jarCookieNames: string[]
  /** Lowercased names of headers contributed by the Persona Vault (names only). */
  vaultHeaderNames: string[]
  /** Lowercased names of caller-supplied auth-bearing headers (e.g. self-minted alg:none Bearer). */
  callerAuthHeaderNames: string[]
  /** True when broker `authMutation` mutated the transmitted credential. */
  authMutated: boolean
}

export interface KernelBrokerRequestPort {
  origin: string
  method: string
  pathAndQuery: string
  headers?: Record<string, string>
  body?: string
  persona?: string
  session?: string
}

export interface KernelBrokerExchangePort {
  origin: string
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  body: string
  durationMs: number
  wireCredentialProvenance?: WireCredentialProvenance
  secretMatches?: ReadonlyArray<{ readonly sha256Prefix: string }>
}
