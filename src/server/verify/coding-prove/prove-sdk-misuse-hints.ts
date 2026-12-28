/**
 * One-line repairs of SDK misuses the static preflight and the round itself both word (`layer: verify`), so the two never
 * drift. Text only: nothing here decides a refusal. Import-free: the preflight's worker thread loads it.
 */

/** The option keys of `kovo.control` and `kovo.probe` (`KovoControlOptions` / `KovoProbeOptions`). */
export const CONTROL_KEYS = ['observe'] as const
export const PROBE_KEYS = ['observe', 'before', 'after', 'witness', 'params', 'raw429'] as const

/** The repair of an option key `kovo.control` does not take. */
export function controlOptionHint(key: string): string {
  const owner = PROBE_KEYS.some(k => k === key)
    ? `{ ${key} } is a kovo.probe option: kovo.probe(fn, { ${key} }); `
    : ''
  return (
    `${owner}kovo.control takes only { observe }, a readback the host runs right before and after the control: ` +
    'await kovo.control(fn, { observe: () => owner.fetch(url) })'
  )
}

/** The repair of reading a response member off what `kovo.probe` returned. */
export const PROVE_RESULT_HINT =
  'kovo.probe returns { probe, control, before, after }, each a user.fetch response or null (kovo.control returns its ' +
  'response directly): const { probe } = await kovo.probe(fn); probe.status; await probe.json()'

/** The body readers of a response; calling one on the `kovo.probe` result throws V8's `x.json is not a function`. */
const BODY_READERS = ['json', 'text'] as const

/**
 * The note of a round that marked a probe and then threw V8's own `TypeError` for a body reader its receiver lacks (`x.json
 * is not a function`); `''` for any other failure.
 */
export const missingBodyReaderNote = (message: string, markedProbe: boolean): string =>
  markedProbe && BODY_READERS.some(name => message.endsWith(`.${name} is not a function`))
    ? `. If that value came from kovo.probe: ${PROVE_RESULT_HINT}`
    : ''
