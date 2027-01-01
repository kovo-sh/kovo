/**
 * `kovo auth-capture --origin <url> --persona <handle> --out <persona-file>`: capture one signed-in browser session as
 * a `browser_session` persona file for `kovo scan --persona <handle>:<persona-file>`.
 *
 * A thin terminal front-end over the host's own interactive login capture (`startInteractiveLoginCapture`): the same
 * sandboxed headless Chromium behind the egress loopback proxy, the same auth wire observer, and the same
 * `ObservedCustodyManifest` the UI capture records. The operator drives the page with Playwright-style stdin lines
 * (`goto`, `click`, `type`, `press`, `screenshot`); `done` (or end of input, like Playwright `--save-storage` on
 * close) snapshots the session, `cancel` discards it. The persona file is written atomically at mode 0600 and
 * re-loaded through `loadPersonaFile` before success. Nothing here prints cookie, header, or storage values: stdout
 * carries one counts-and-origins JSON line.
 */
import { randomUUID } from 'node:crypto'
import { closeSync, fsyncSync, openSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { parseArgs } from 'node:util'
import { personaHandle } from '../../src/domain.ts'
import { isScanTargetOrigin } from '../../src/domain/project-inputs.ts'
import {
  startInteractiveLoginCapture,
  summarizeCapture,
  type InteractiveLoginCaptureSession,
} from '../../src/server/boundary/auth/browser-session-auth.ts'
import { captureDocumentOf, type CaptureSnapshot } from '../../src/server/boundary/custody/vault.ts'
import { AGENT_EXIT_CODES, type AgentExitCode } from '../../src/shared/agent-contract/index.ts'
import { validateOriginForCli } from './cli-args.ts'
import { BROWSER_SESSION_PERSONA_FILE_KIND, loadPersonaFile } from './cli-persona-file.ts'

const USAGE = [
  'Usage: kovo auth-capture --origin <url> --persona <handle> --out <persona-file>',
  '',
  '<url> is an app on this computer or in one of its labs, the only target Kovo scans.',
  'Opens a sandboxed headless Chromium at <url> and reads commands from stdin, one per line:',
  '  goto <url>           Navigate (page.goto)',
  '  click <x> <y>        Left-click viewport coordinates (page.mouse.click)',
  '  type <text>          Insert text into the focused element (page.keyboard.insertText)',
  '  press <key>          Press one key, e.g. Enter, Tab, Escape, Backspace (page.keyboard.press)',
  '  screenshot <file>    Save the latest JPEG frame (mode 0600) to look at the page',
  '  url                  Print the current origin + path',
  '  done                 Save the signed-in session (end of input also saves)',
  '  cancel               Discard the session',
  '',
  'Writes a mode-0600 persona file {"authKind":"browser_session", ...} for',
  '"kovo scan --origin <url> --persona <handle>:<persona-file>".',
].join('\n')

/** CDP `Input.dispatchKeyEvent` codec for the keys whose press must also emit text (form submit, focus move). */
const KEY_CODEC: Readonly<Record<string, { readonly vk: number; readonly text?: string }>> =
  Object.freeze({
    Enter: { vk: 13, text: '\r' },
    Tab: { vk: 9, text: '\t' },
    Escape: { vk: 27 },
    Backspace: { vk: 8 },
  })

class AuthCaptureUsageError extends Error {}

interface AuthCaptureArgs {
  readonly origin: string
  readonly handle: string
  readonly out: string
}

function parseAuthCaptureArgs(argv: readonly string[]): AuthCaptureArgs | 'help' {
  let values: {
    origin?: string
    persona?: string
    out?: string
    help?: boolean
  }
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: false,
      options: {
        origin: { type: 'string' },
        persona: { type: 'string' },
        out: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
      },
    }))
  } catch (err) {
    throw new AuthCaptureUsageError((err as Error).message)
  }
  if (values.help) return 'help'
  if (!values.origin || !values.persona || !values.out)
    throw new AuthCaptureUsageError('--origin, --persona, and --out are required.')
  const handle = personaHandle.safeParse(values.persona)
  if (!handle.success)
    throw new AuthCaptureUsageError(`Invalid --persona handle "${values.persona}".`)
  if (!isScanTargetOrigin(values.origin))
    throw new AuthCaptureUsageError(
      `--origin ${displayUrl(values.origin)} is not an app on this computer or in one of its labs; Kovo signs in to nothing else.`,
    )
  return {
    origin: validateOriginForCli(values.origin, true),
    handle: handle.data,
    out: resolve(values.out),
  }
}

/** Origin + path only: query strings and fragments can carry auth codes, so they never reach the terminal. */
function displayUrl(raw: string): string {
  try {
    const url = new URL(raw)
    return `${url.origin}${url.pathname}`
  } catch {
    return '<non-http page>'
  }
}

/**
 * Write `body` to `path` atomically (same-dir temp + rename), owner-only from the first byte. `validate` runs on
 * the temp file before the rename, so a body that fails it never replaces (or deletes) an existing `path`.
 */
function writeOwnerOnlyFileAtomic(
  path: string,
  body: string | Uint8Array,
  validate: (tmpPath: string) => void,
): void {
  const tmp = join(dirname(path), `.${randomUUID()}.kovo-tmp`)
  const fd = openSync(tmp, 'wx', 0o600)
  try {
    try {
      writeFileSync(fd, body)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    validate(tmp)
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** Run one operator command line against the live capture; `done` / `cancel` end the command stream. */
async function runCaptureCommand(
  session: InteractiveLoginCaptureSession,
  line: string,
): Promise<'continue' | 'done' | 'cancel'> {
  const trimmed = line.trim()
  if (!trimmed || trimmed.startsWith('#')) return 'continue'
  const space = trimmed.indexOf(' ')
  const verb = space < 0 ? trimmed : trimmed.slice(0, space)
  const rest = space < 0 ? '' : trimmed.slice(space + 1)
  switch (verb) {
    case 'done':
    case 'cancel':
      return verb
    case 'goto': {
      const { url } = await session.navigate(rest.trim())
      console.error(`[kovo] auth-capture: at ${displayUrl(url)}`)
      return 'continue'
    }
    case 'click': {
      const [x, y] = rest.trim().split(/\s+/).map(Number)
      if (!Number.isFinite(x) || !Number.isFinite(y))
        throw new Error('click expects "<x> <y>" numbers.')
      await session.dispatchMouse({
        type: 'mousePressed',
        x: x as number,
        y: y as number,
        button: 'left',
      })
      await session.dispatchMouse({
        type: 'mouseReleased',
        x: x as number,
        y: y as number,
        button: 'left',
      })
      return 'continue'
    }
    case 'type':
      await session.dispatchKey({ type: 'insertText', text: rest })
      return 'continue'
    case 'press': {
      const key = rest.trim()
      if (!key) throw new Error('press expects a key name.')
      const codec = KEY_CODEC[key]
      const down = codec
        ? { windowsVirtualKeyCode: codec.vk, ...(codec.text ? { text: codec.text } : {}) }
        : {}
      await session.dispatchKey({ type: 'keyDown', key, code: key, ...down })
      await session.dispatchKey({
        type: 'keyUp',
        key,
        code: key,
        ...(codec ? { windowsVirtualKeyCode: codec.vk } : {}),
      })
      return 'continue'
    }
    case 'screenshot': {
      const frame = session.latestFrame()
      if (!frame) throw new Error('No screencast frame yet; wait for the page to render.')
      const path = resolve(rest.trim() || 'auth-capture.jpg')
      writeOwnerOnlyFileAtomic(path, Buffer.from(frame.data, 'base64'), () => undefined) // any JPEG frame
      console.error(`[kovo] auth-capture: frame saved to ${path}`)
      return 'continue'
    }
    case 'url':
      console.error(`[kovo] auth-capture: at ${displayUrl(session.currentUrl())}`)
      return 'continue'
    default:
      throw new Error(
        `Unknown command "${verb}". Commands: goto, click, type, press, screenshot, url, done, cancel.`,
      )
  }
}

/** Read stdin commands until `done` / end of input (save) or `cancel` / SIGINT / SIGTERM (discard). */
async function driveCapture(session: InteractiveLoginCaptureSession): Promise<'done' | 'cancel'> {
  const rl = createInterface({ input: process.stdin, terminal: false })
  let interrupted = false
  const interrupt = () => {
    interrupted = true
    rl.close()
  }
  process.once('SIGINT', interrupt)
  process.once('SIGTERM', interrupt)
  try {
    for await (const line of rl) {
      if (session.state !== 'active') break
      try {
        const next = await runCaptureCommand(session, line)
        if (next !== 'continue') return next
      } catch (err) {
        console.error(`[kovo] auth-capture: ${err instanceof Error ? err.message : String(err)}`)
      }
    }
    return interrupted ? 'cancel' : 'done'
  } finally {
    process.off('SIGINT', interrupt)
    process.off('SIGTERM', interrupt)
    rl.close()
  }
}

/** The persona file body: the captured bundle plus its verify path, loadable by `loadPersonaFile`. */
function browserSessionPersonaFile(
  args: AuthCaptureArgs,
  capture: CaptureSnapshot,
  verifyPath: string,
): string {
  return `${JSON.stringify(
    {
      authKind: BROWSER_SESSION_PERSONA_FILE_KIND,
      roleLabel: args.handle,
      originAllowlist: [args.origin],
      verifyPath,
      storageState: captureDocumentOf(capture),
    },
    null,
    2,
  )}\n`
}

/** `kovo auth-capture ...`: `0` saved, `1` capture/write failure or canceled, `8` usage. */
export async function runAuthCaptureCli(argv: readonly string[]): Promise<AgentExitCode> {
  let args: AuthCaptureArgs | 'help'
  try {
    args = parseAuthCaptureArgs(argv)
  } catch (err) {
    console.error(
      `[kovo] auth-capture: ${err instanceof Error ? err.message : String(err)}\n${USAGE}`,
    )
    return err instanceof AuthCaptureUsageError ? AGENT_EXIT_CODES.usage : AGENT_EXIT_CODES.error
  }
  if (args === 'help') {
    console.log(USAGE)
    return AGENT_EXIT_CODES.ok
  }
  let session: InteractiveLoginCaptureSession
  try {
    session = await startInteractiveLoginCapture({
      projectId: 'cli-auth-capture',
      targetOrigin: args.origin,
      allowLocalLab: true,
    })
  } catch (err) {
    console.error(
      `[kovo] auth-capture: could not start the capture browser: ${(err as Error).message}`,
    )
    return AGENT_EXIT_CODES.error
  }
  try {
    const loadError = session.lastError()
    console.error(
      `[kovo] auth-capture: browser at ${displayUrl(session.currentUrl())}${loadError ? ` (${loadError})` : ''}`,
    )
    console.error(
      '[kovo] auth-capture: sign in, then send "done" (or "cancel"). "kovo auth-capture --help" lists commands.',
    )
    if ((await driveCapture(session)) === 'cancel') {
      await session.cancelCapture()
      console.error('[kovo] auth-capture: canceled; no persona file written.')
      return AGENT_EXIT_CODES.error
    }
    const bundle = await session.completeCapture()
    const summary = summarizeCapture(bundle, session.captureMetadata(), session.needsSecondSignIn())
    if (summary.needsSecondSignIn)
      console.error(
        '[kovo] auth-capture: the app sends request headers that one sign-in cannot tell from a fixed selector; they were ' +
          'not saved. If the persona is signed out in a scan, capture it in the dashboard, which compares two sign-ins.',
      )
    writeOwnerOnlyFileAtomic(
      args.out,
      browserSessionPersonaFile(args, bundle, summary.verifyPath),
      tmp => {
        try {
          loadPersonaFile(`${args.handle}:${tmp}`, [args.origin], true)
        } catch (err) {
          throw new Error(
            `captured persona file failed to load; ${args.out} left unchanged: ${(err as Error).message}`,
          )
        }
      },
    )
    const manifest = bundle.custodyManifest
    console.log(
      JSON.stringify({
        event: 'cli.auth_capture.saved',
        persona: args.handle,
        out: args.out,
        targetOrigin: summary.targetOrigin,
        cookieCount: summary.cookieCount,
        originCount: summary.originCount,
        headerNames: summary.headerNames,
        capturedIdpOrigins: summary.capturedIdpOrigins,
        needsSecondSignIn: summary.needsSecondSignIn,
        custodyRefreshTuples: manifest?.refreshTuples.length ?? 0,
        custodyTruncated: manifest?.truncated ?? false,
      }),
    )
    return AGENT_EXIT_CODES.ok
  } catch (err) {
    console.error(`[kovo] auth-capture: ${err instanceof Error ? err.message : String(err)}`)
    return AGENT_EXIT_CODES.error
  } finally {
    await session.dispose()
  }
}
