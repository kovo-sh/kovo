/**
 * `kovo auth capture <url> [--json]` (c58 M5): a human signs in once in a headed browser and the resulting browser
 * session is stored as a mode-`0600` `BrowserStorageBundle` credential file (`writeBrowserSessionCredentialFile`)
 * under the kovo credentials dir. The envelope carries only the file path and counts, never a cookie or token value
 * (the captured bundle's secrets are added to the envelope sink's exact-secret scrub list as well).
 *
 * A capture needs a human at a display: with no display (SSH session, CI, container) the command does not launch a
 * browser and returns `needs_human` (3) with the exact command to re-run on a workstation. A capture that ends with
 * no cookies and no storage (the human closed the window before signing in) is `needs_human` too, and nothing is
 * written. The headed browser is an injected port ({@link AuthCaptureBrowserPort}); the dispatcher binds it.
 */
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import type { AgentEnvelope, AgentEnvelopeInput } from '../../../shared/agent-contract/index.ts'
import {
  extractBrowserBundleSecrets,
  normalizeBrowserStorageBundle,
  writeBrowserSessionCredentialFile,
} from '../../boundary/custody/vault-browser-session.ts'
import type { ConfigEnv } from '../../core/config/schema.ts'
import { type AgentEnvelopeSink, emitAgentEnvelope } from './agent-envelope.ts'

const COMMAND = 'kovo auth capture'

/** Whether a human can drive a headed browser from this process. */
export type AuthCaptureDisplay =
  | { readonly kind: 'interactive'; readonly via: string }
  | { readonly kind: 'headless'; readonly reason: string }

/**
 * Display detection from the process env + platform: CI never has a human; macOS / Windows desktops always have a
 * window server unless reached over SSH; every other platform needs an X11 (`DISPLAY`) or Wayland socket.
 */
export function detectAuthCaptureDisplay(env: ConfigEnv, platform: string): AuthCaptureDisplay {
  const set = (name: string): boolean => (env[name] ?? '').trim() !== ''
  if (set('CI')) return { kind: 'headless', reason: 'CI environment' }
  if (platform === 'darwin' || platform === 'win32') {
    return set('SSH_CONNECTION')
      ? { kind: 'headless', reason: 'remote SSH session' }
      : { kind: 'interactive', via: platform }
  }
  if (set('WAYLAND_DISPLAY')) return { kind: 'interactive', via: 'wayland' }
  if (set('DISPLAY')) return { kind: 'interactive', via: 'x11' }
  return { kind: 'headless', reason: 'no DISPLAY or WAYLAND_DISPLAY' }
}

/** Headed browser the human signs in with; resolves with Playwright `storageState` once the human closes it. */
export interface AuthCaptureBrowserPort {
  readonly capture: (input: {
    readonly targetUrl: string
    readonly signal: AbortSignal
  }) => Promise<{ readonly storageState: unknown }>
}

export interface AuthCaptureCliPorts {
  readonly display: AuthCaptureDisplay
  readonly browser: AuthCaptureBrowserPort
  /** `kovoCredentialsDir(<data dir>)`; created `0700` on first write. */
  readonly credentialsDir: string
  readonly signal: AbortSignal
  readonly sink: AgentEnvelopeSink
  readonly now: () => number
}

const USAGE = 'Usage: kovo auth capture <http(s) url> [--json]'

/** Stable per-origin credential file name (the origin itself never becomes a path segment). */
function sessionFileName(origin: string): string {
  return `browser-session-${createHash('shake256', { outputLength: 12 }).update(origin).digest('hex')}.json`
}

function targetOf(argv: readonly string[]): { url: URL } | { error: string } {
  let positionals: string[]
  try {
    positionals = parseArgs({
      args: [...argv],
      options: { json: { type: 'boolean' } },
      allowPositionals: true,
      strict: true,
    }).positionals
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { error: err.message }
  }
  if (positionals[0] !== 'capture') return { error: 'expected the `capture` subcommand' }
  if (positionals.length !== 2) return { error: 'expected exactly one target URL' }
  const raw = positionals[1] ?? ''
  if (!URL.canParse(raw)) return { error: 'target is not a URL' }
  const url = new URL(raw)
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    return { error: 'target must be http(s)' }
  return { url }
}

/** The headed capture; a rejection (browser crash, launch refusal, cancellation) is reported, never swallowed. */
async function captureSession(
  ports: AuthCaptureCliPorts,
  url: URL,
): Promise<{ readonly storageState: unknown } | { readonly failed: string }> {
  if (ports.signal.aborted) return { failed: 'capture canceled before the browser launched' }
  try {
    return await ports.browser.capture({ targetUrl: url.href, signal: ports.signal })
  } catch (err) {
    return { failed: err instanceof Error ? err.message : String(err) }
  }
}

/** `kovo auth capture <url>`: the envelope is the only output; the process exit code is its `exitCode`. */
export async function runAuthCaptureCli(
  argv: readonly string[],
  ports: AuthCaptureCliPorts,
): Promise<AgentEnvelope> {
  const startedAt = ports.now()
  const emit = (
    rest: Omit<AgentEnvelopeInput, 'command' | 'telemetry'>,
    sink: AgentEnvelopeSink = ports.sink,
  ): AgentEnvelope =>
    emitAgentEnvelope(
      {
        command: COMMAND,
        ...rest,
        telemetry: { durationMs: Math.max(0, ports.now() - startedAt), runId: null },
      },
      sink,
    )
  const target = targetOf(argv)
  if ('error' in target) {
    return emit({
      status: 'usage',
      data: { origin: null, sessionPath: null },
      warnings: [{ code: 'usage', message: target.error }],
      remediation: [{ code: 'usage', message: USAGE, command: null }],
    })
  }
  const origin = target.url.origin
  const rerun = `kovo auth capture ${origin} --json`
  if (ports.display.kind === 'headless') {
    return emit({
      status: 'needs_human',
      data: { origin, sessionPath: null, display: 'headless' },
      warnings: [
        {
          code: 'no_display',
          message: `No display for a headed browser: ${ports.display.reason}.`,
        },
      ],
      remediation: [
        {
          code: 'capture_on_workstation',
          message: 'Run the capture on a machine with a display and sign in as the persona.',
          command: rerun,
        },
      ],
    })
  }
  const captured = await captureSession(ports, target.url)
  if ('failed' in captured) {
    const interrupted = ports.signal.aborted
    return emit({
      status: interrupted ? 'interrupted' : 'error',
      data: { origin, sessionPath: null, display: ports.display.via },
      warnings: [
        { code: interrupted ? 'interrupted' : 'capture_failed', message: captured.failed },
      ],
      remediation: interrupted
        ? []
        : [{ code: 'retry_capture', message: 'Retry the capture.', command: rerun }],
    })
  }
  const bundle = normalizeBrowserStorageBundle(
    {
      v: 1,
      kind: 'browser_session',
      targetOrigin: origin,
      capturedAt: ports.now(),
      storageState: captured.storageState,
    },
    origin,
  )
  const storageEntries = bundle.storageState.origins.reduce((n, o) => n + o.localStorage.length, 0)
  const sink: AgentEnvelopeSink = {
    stdout: ports.sink.stdout,
    secrets: [
      ...ports.sink.secrets,
      ...extractBrowserBundleSecrets(bundle).map(value => ({
        value,
        placeholder: '[redacted:browser_session]',
      })),
    ],
  }
  if (bundle.storageState.cookies.length === 0 && storageEntries === 0) {
    return emit(
      {
        status: 'needs_human',
        data: { origin, sessionPath: null, display: ports.display.via },
        warnings: [
          {
            code: 'no_session_captured',
            message: 'The browser closed without any cookie or storage.',
          },
        ],
        remediation: [
          {
            code: 'sign_in_before_closing',
            message: 'Sign in fully, then close the browser window.',
            command: rerun,
          },
        ],
      },
      sink,
    )
  }
  const sessionPath = join(ports.credentialsDir, sessionFileName(origin))
  const written = writeBrowserSessionCredentialFile(sessionPath, bundle)
  return emit(
    {
      status: 'ok',
      data: {
        origin,
        sessionPath,
        display: ports.display.via,
        cookies: written.storageState.cookies.length,
        storageOrigins: written.storageState.origins.length,
        storageEntries,
      },
      warnings: [],
      remediation: [],
    },
    sink,
  )
}
