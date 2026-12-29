/**
 * One-line repairs of SDK misuses the static preflight and the round itself both word (`layer: verify`), so the two never
 * drift. Text only: nothing here decides a refusal. Import-free: the preflight's worker thread loads it.
 */

/** The option keys of `kovo.control` and `kovo.probe` (`KovoControlOptions` / `KovoProbeOptions`). */
export const CONTROL_KEYS = ['observe'] as const
export const PROBE_KEYS = ['observe', 'before', 'after', 'witness', 'params', 'raw429'] as const

/** The repair of an option key `kovo.control` does not take: its own one, and every key that belongs on `kovo.probe`. */
export const CONTROL_OPTIONS_HINT =
  'kovo.control takes only { observe }, a readback the host runs right before and after the control: ' +
  'await kovo.control(fn, { observe: () => owner.fetch(url) }). ' +
  `kovo.probe(fn, opts) is the one that takes ${PROBE_KEYS.map(k => `{ ${k} }`).join(' / ')}`

/** A write that only queues a job: where its create request and its polling reads go. */
export const QUEUED_JOB_READS =
  'Queued job: send any baseline read first (kovo.setup), return only the create POST response from kovo.control / ' +
  'kovo.probe (capture the job id there), and run every polling read inside { observe: () => poll(jobId) }; never ' +
  'poll inside control / probe, and never combine { observe } with { after }'

/** The repair of reading a response member off what `kovo.probe` returned. */
export const PROVE_RESULT_HINT =
  'kovo.probe returns { probe, control, before, after }, each a user.fetch response or null (kovo.control returns its ' +
  'response directly): const { probe } = await kovo.probe(fn); probe.status; await probe.json()'

/**
 * The note of a round that marked a probe and then threw V8's own `TypeError` for a body reader its receiver lacks (`x.json
 * is not a function`); `''` for any other failure.
 */
export const missingBodyReaderNote = (message: string, markedProbe: boolean): string =>
  markedProbe &&
  (message.endsWith('.json is not a function') || message.endsWith('.text is not a function'))
    ? `. If that value came from kovo.probe: ${PROVE_RESULT_HINT}`
    : ''
