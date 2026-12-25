/** CLI process hardening + startup self-check (split from `scripts/cli.ts`; re-exported there). */
import { disableConcurrentV8Recompilation } from '../../src/server/verify/coding-prove/v8-recompilation.ts'

export interface CliHardeningStatus {
  prototypeClean: boolean
  prototypeSealed: boolean
  disableProtoDelete: boolean
  linearRegexpFallback: boolean
  concurrentRecompilationDisabled: boolean
  regexpSelfCheckMs: number | null
  warnings: string[]
}

// Use --disable-proto=delete instead of --disable-proto=throw: playwright-core's colors helper assigns
// `builder.__proto__ = proto` in formatCallLog (playwright-core/lib/utilsBundle.js:591), which throws
// ERR_PROTO_ACCESS under --disable-proto=throw while --disable-proto=delete removes Object.prototype.__proto__
// without breaking Playwright error formatting.
const CLI_RECOMMENDED_HARDENING_FLAGS =
  '--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000'

export function assertCliObjectPrototypeIntegrity(): void {
  const pollutedKeys = Object.keys(Object.prototype)
  if (pollutedKeys.length > 0) {
    throw new Error(
      `Object.prototype integrity check failed: unexpected own enumerable properties [${pollutedKeys.join(', ')}]`,
    )
  }
}

export function hardenCliProcess(options?: {
  requireFlags?: boolean
  requireLinearRegexp?: boolean
  sealPrototype?: boolean
  quiet?: boolean
}): CliHardeningStatus {
  assertCliObjectPrototypeIntegrity()
  const concurrentRecompilationDisabled = disableConcurrentV8Recompilation()

  if (options?.sealPrototype !== false && !Object.isSealed(Object.prototype)) {
    Object.seal(Object.prototype)
  }

  // Under --disable-proto=delete, Node removes `Object.prototype.__proto__` cleanly so `__proto__`
  // reads return undefined and property assignment cannot mutate Object.prototype, while
  // playwright-core/lib/utilsBundle.js:591 (`builder.__proto__ = proto`) does not crash.
  const disableProtoDelete =
    Object.getOwnPropertyDescriptor(Object.prototype, '__proto__') === undefined

  const nodeOptionsTokens = (process.env.NODE_OPTIONS ?? '').trim().split(/\s+/).filter(Boolean)
  const linearFlagPresent =
    process.execArgv.includes('--enable-experimental-regexp-engine-on-excessive-backtracks') ||
    nodeOptionsTokens.includes('--enable-experimental-regexp-engine-on-excessive-backtracks')

  let regexpSelfCheckMs: number | null = null
  let linearRegexpFallback = false
  if (linearFlagPresent) {
    const probeRe = /(a+)+b/
    const t0 = performance.now()
    probeRe.test(`${'a'.repeat(32)}!`)
    regexpSelfCheckMs = Number((performance.now() - t0).toFixed(2))
    linearRegexpFallback = regexpSelfCheckMs < 50
  }

  const warnings: string[] = []
  let linearFailureMessage: string | null = null
  if (!disableProtoDelete) {
    warnings.push(
      `CLI started without --disable-proto=delete (recommended: node ${CLI_RECOMMENDED_HARDENING_FLAGS} scripts/cli.ts)`,
    )
  }
  if (!linearRegexpFallback) {
    linearFailureMessage = linearFlagPresent
      ? `Linear regexp fallback self-check exceeded 50 ms (${regexpSelfCheckMs} ms).`
      : `CLI requires --enable-experimental-regexp-engine-on-excessive-backtracks to prevent regex backtracking stalls. Launch via "npm run scan" or: node ${CLI_RECOMMENDED_HARDENING_FLAGS} scripts/cli.ts`
    warnings.push(linearFailureMessage)
  }

  const requireFlags = options?.requireFlags ?? process.env.KOVO_REQUIRE_HARDENED_NODE === '1'
  const allowUnhardenedForTest = process.env.KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST === '1'
  // R3-H-11 backstop: linear-regexp fallback is mandatory at startup unless an explicit test opt-out
  // (`KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST=1`) or `requireFlags: false` / `requireLinearRegexp: false` is set.
  const requireLinearRegexp =
    options?.requireLinearRegexp ??
    (requireFlags ? true : options?.requireFlags === false ? false : !allowUnhardenedForTest)

  if (requireFlags && warnings.length > 0) {
    throw new Error(`CLI process hardening check failed: ${warnings.join(' | ')}`)
  }
  if (requireLinearRegexp && linearFailureMessage) {
    throw new Error(`CLI process hardening check failed: ${linearFailureMessage}`)
  }
  if (!options?.quiet) {
    for (const w of warnings) console.warn(`[kovo:hardening] ${w}`)
  }

  return {
    prototypeClean: true,
    prototypeSealed: Object.isSealed(Object.prototype),
    disableProtoDelete,
    linearRegexpFallback,
    concurrentRecompilationDisabled,
    regexpSelfCheckMs,
    warnings,
  }
}
