/** Host process hardening + startup self-check for `scripts/serve.ts` (split from it; re-exported there). */

export interface HostHardeningStatus {
  prototypeClean: boolean
  prototypeSealed: boolean
  disableProtoDelete: boolean
  linearRegexpFallback: boolean
  regexpSelfCheckMs: number | null
  warnings: string[]
}

// Use --disable-proto=delete instead of --disable-proto=throw: playwright-core's colors helper assigns
// `builder.__proto__ = proto` in formatCallLog (playwright-core/lib/utilsBundle.js:591), which throws
// ERR_PROTO_ACCESS under --disable-proto=throw while --disable-proto=delete removes Object.prototype.__proto__
// without breaking Playwright error formatting.
const RECOMMENDED_HARDENING_FLAGS =
  '--disable-proto=delete --enable-experimental-regexp-engine-on-excessive-backtracks --regexp-backtracks-before-fallback=10000'

/**
 * Verify that `Object.prototype` has no unexpected enumerable properties (detects pre-existing
 * prototype pollution before serving requests).
 */
export function assertObjectPrototypeIntegrity(): void {
  const pollutedKeys = Object.keys(Object.prototype)
  if (pollutedKeys.length > 0) {
    throw new Error(
      `Object.prototype integrity check failed: unexpected own enumerable properties [${pollutedKeys.join(', ')}]`,
    )
  }
}

/**
 * R2-C-2 / H-32 process-level hardening and startup self-check:
 * 1. Verifies `Object.prototype` has no unexpected enumerable keys.
 * 2. Seals `Object.prototype` so no new properties can be attached process-wide (while preserving
 *    compatibility with third-party subclasses such as Playwright's SourceMapGenerator).
 * 3. Checks whether `--disable-proto=delete` and `--enable-experimental-regexp-engine-on-excessive-backtracks`
 *    are active and runs a bounded exponential-regex self-check when the linear fallback is enabled.
 */
export function hardenHostProcess(options?: {
  requireFlags?: boolean
  requireLinearRegexp?: boolean
  sealPrototype?: boolean
  quiet?: boolean
}): HostHardeningStatus {
  assertObjectPrototypeIntegrity()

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
      `Node started without --disable-proto=delete (recommended: node ${RECOMMENDED_HARDENING_FLAGS} scripts/serve.ts)`,
    )
  }
  if (!linearRegexpFallback) {
    linearFailureMessage = linearFlagPresent
      ? `Linear regexp fallback self-check exceeded 50 ms (${regexpSelfCheckMs} ms).`
      : `Node requires --enable-experimental-regexp-engine-on-excessive-backtracks to prevent regex backtracking stalls. Launch via "npm start" or: node ${RECOMMENDED_HARDENING_FLAGS} scripts/serve.ts`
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
    throw new Error(`Host process hardening check failed: ${warnings.join(' | ')}`)
  }
  if (requireLinearRegexp && linearFailureMessage) {
    throw new Error(`Host process hardening check failed: ${linearFailureMessage}`)
  }
  if (!options?.quiet) {
    for (const w of warnings) console.warn(`[kovo:hardening] ${w}`)
  }

  return {
    prototypeClean: true,
    prototypeSealed: Object.isSealed(Object.prototype),
    disableProtoDelete,
    linearRegexpFallback,
    regexpSelfCheckMs,
    warnings,
  }
}
