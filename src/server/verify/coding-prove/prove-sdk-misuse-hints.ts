/**
 * One-line repairs of SDK misuses the static preflight and the round itself both word (`layer: verify`), so the two never
 * drift. Text only: nothing here decides a refusal. Import-free: the preflight's worker thread loads it.
 */

/** What both the phase lint (`prove-ts-phase-shape-lint.ts`) and the blocks (`prove-fork-blocks.ts`) say of a wrong place. */
export const ONE_PROBE = 'a script proves one probe: call kovo.probe once'
export const ONE_CONTROL = 'the unnamed control already ran: a script has one'
export const AFTER_PROBE = 'ran after kovo.probe: the order is setup, control, probe'

/** How a script sends a request, in the words of the global `fetch` the realm poisons (`prove-sandbox-realm-membrane.ts`). */
export const KOVO_FETCH_USAGE =
  'await owner.fetch(url, { method?, json?, form?, query?, headers? }) (const { owner } = kovo.users, or kovo.user(id))'

/** The repair of a call of the global `fetch`. */
export const AMBIENT_FETCH_HINT =
  'the global fetch() speaks as no user and always throws here: await kovo.user(id).fetch(url)'

/** The repair of a shell `$(cat <file>)` left in the script text. */
export const SHELL_CAT_HINT =
  'the script is JavaScript, so no shell expands $(cat <file>) in it: pass the file on the command line, ' +
  'kovo-run --args "$(cat <file.json>)", and read kovo.args.<key>'

/** The repair of a key read off `kovo.users` that is no slot (`prove-users-slot-guard.ts` words the run-time one). */
export const USERS_HINT =
  "kovo.users is a fixed slot map plus this run's persona ids: " +
  'kovo.user("<id>") (one persona by id) | kovo.users.all (every persona)'

/** The repair of a `hypothesis` key in the options of `kovo.probe`. */
export const HYPOTHESIS_HINT =
  "the hypothesis is a CLI flag, not a script key: kovo-run --hypothesis '<claimed impact>' <<'EOF' ... EOF"

/** The repair of a member `name` a `user.fetch` response does not have. */
export const responseMemberHint = (name: string): string =>
  `a response throws on a member it lacks, even under typeof or ?. : read a body field with (await r.json()).${name}, ` +
  `test presence with '${name}' in r`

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
