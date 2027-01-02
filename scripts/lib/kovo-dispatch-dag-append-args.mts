/**
 * kovo-dispatch `--append <run-id|latest>` argv parser (single job flags XOR `--dag <extra.json>`), split out of
 * kovo-dispatch-dag-inbox.mts (the appender / runner live-append inbox, its only caller).
 */
import { ALLOW_DEEP_DAG_FLAG } from './dag-parallelism-lint.mts'
import { GEMINI_OPT_IN_KEYS } from './dispatch-agy.mts'
import { separateFlagValue } from './dispatch-flag-value.mts'
import { ALLOW_PROACTIVE_CYBER_FLAG } from './dispatch-proactive-cyber.mts'
import { ANY_ROOM_FLAG } from './kovo-dispatch-dag-room.mts'
import { REPEAT_PATCH_FLAG_KEYS } from './repeat-patch-tripwire.mts'

type UsageErrorCtor = new (message: string) => Error
type RawEntry = Record<string, unknown>

const { ALLOW_RAW_SECURITY_TERMS_FLAG } = (await import(
  new URL('../check-worker-brief.mjs', import.meta.url).href
)) as { ALLOW_RAW_SECURITY_TERMS_FLAG: string }

export const APPEND_FLAG = '--append'

export interface AppendArgs {
  target: string
  dagFile: string | null
  single: RawEntry
  autoChain: boolean
  anyRoom: boolean
  dryRun: boolean
  optIns: string[]
  allowRawSecurityTerms: boolean
  allowProactiveCyber: boolean
  allowDeepDagReason: string | null
}

const SINGLE_APPEND_FLAGS: Record<string, string> = {
  '--stream': 'stream',
  '--prompt-file': 'promptFile',
  '--title': 'title',
  '--why': 'why',
  '--model': 'model',
  '--effort': 'effort',
  '--mode': 'mode',
  ...REPEAT_PATCH_FLAG_KEYS,
}
/** The appended job's own kernel opt-in; without one it takes the live run's. */
const KERNEL_FLAGS: Record<string, string> = {
  '--kernel-review': 'kernelReview',
  '--allow-kernel': 'allowKernel',
}
const LIST_FLAGS: Record<string, string> = {
  '--lease': 'lease',
  '--depends-on': 'dependsOn',
  '--lease-wait': 'leaseWait',
}

/** Parse `--append` argv (single job flags XOR `--dag <extra.json>`). */
export function parseAppendArgs(argv: readonly string[], UsageError: UsageErrorCtor): AppendArgs {
  const out: AppendArgs = {
    target: '',
    dagFile: null,
    single: {},
    autoChain: true,
    anyRoom: false,
    dryRun: false,
    optIns: [],
    allowRawSecurityTerms: false,
    allowProactiveCyber: false,
    allowDeepDagReason: null,
  }
  const optInFlags: Record<string, string> = GEMINI_OPT_IN_KEYS
  for (let i = 0; i < argv.length; i++) {
    const eq = argv[i].startsWith('--') ? argv[i].indexOf('=') : -1
    const flag = eq > 0 ? argv[i].slice(0, eq) : argv[i]
    const take = () => {
      if (eq > 0) return argv[i].slice(eq + 1)
      return separateFlagValue(flag, argv[++i], UsageError)
    }
    // A boolean flag: bare = on; `=true` / `=false` explicit; any other `=value` is refused (never read as on).
    const bool = () => {
      if (eq <= 0) return true
      const v = argv[i].slice(eq + 1)
      if (v === 'true' || v === 'false') return v === 'true'
      throw new UsageError(`${flag} takes no value or =true/=false, got ${JSON.stringify(v)}`)
    }
    if (flag === APPEND_FLAG) out.target = take()
    else if (flag === '--dag') out.dagFile = take()
    else if (SINGLE_APPEND_FLAGS[flag]) out.single[SINGLE_APPEND_FLAGS[flag]] = take()
    else if (KERNEL_FLAGS[flag]) out.single[KERNEL_FLAGS[flag]] = bool()
    else if (LIST_FLAGS[flag]) {
      const key = LIST_FLAGS[flag]
      const prev = (out.single[key] as string[] | undefined) ?? []
      out.single[key] = [
        ...prev,
        ...take()
          .split(',')
          .map(s => s.trim())
          .filter(Boolean),
      ]
    } else if (flag === '--no-auto-chain') out.autoChain = !bool()
    else if (flag === ANY_ROOM_FLAG) out.anyRoom = bool()
    else if (flag === '--dry-run') out.dryRun = bool()
    else if (flag === ALLOW_RAW_SECURITY_TERMS_FLAG) out.allowRawSecurityTerms = bool()
    else if (flag === ALLOW_PROACTIVE_CYBER_FLAG) out.allowProactiveCyber = bool()
    else if (flag === ALLOW_DEEP_DAG_FLAG) out.allowDeepDagReason = take()
    else if (Object.hasOwn(optInFlags, flag)) {
      if (bool()) out.optIns.push(optInFlags[flag])
    } else throw new UsageError(`${APPEND_FLAG}: unsupported option ${flag}`)
  }
  if (!out.target) throw new UsageError(`${APPEND_FLAG} needs <run-id|latest>`)
  if (out.target !== 'latest' && !/^[A-Za-z0-9][A-Za-z0-9.-]{0,95}$/.test(out.target))
    throw new UsageError(`${APPEND_FLAG}: invalid run id ${JSON.stringify(out.target)}`)
  const singles = Object.keys(out.single)
  if (out.dagFile && singles.length)
    throw new UsageError(
      `${APPEND_FLAG} --dag cannot be combined with ${singles.join(', ')} (put them in the manifest)`,
    )
  if (!out.dagFile && (!out.single.stream || !out.single.promptFile))
    throw new UsageError(
      `${APPEND_FLAG} needs --stream <slug> --prompt-file <f>, or --dag <extra.json>`,
    )
  return out
}
