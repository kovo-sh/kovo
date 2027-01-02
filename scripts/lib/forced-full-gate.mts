/**
 * The switch that takes the test picker back: with `KOVO_GATE_FULL=1` (`KOVO_GATE_FORCE_FULL=1` in CI) both checks run every
 * fast test. Another machine may pick the tests, and it sees this host's environment only through the command it is sent, so
 * every sender of such a command puts `forcedFullPrefix` in front.
 */
type Env = Readonly<Record<string, string | undefined>>

export const fullGateForced = (env: Env): boolean =>
  env.KOVO_GATE_FULL === '1' || env.KOVO_GATE_FORCE_FULL === '1'

/** The switch as the start of a shell command, with its trailing space; '' when it is off. */
export const forcedFullPrefix = (env: Env): string =>
  fullGateForced(env) ? 'KOVO_GATE_FULL=1 ' : ''
