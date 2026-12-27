/**
 * R3-05 P0 clean-twin mutator Family CJ: a confirming `signed_url_mint` `key_traversal` pair becomes a member of an open
 * tree that stores the plain folder under a rewritten tail (`shared/docs` -> `shared/documents`), beside a deeper
 * preview key that holds the folder as sent (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-signed-links-57a935055278-p0-fc49145952: the plain file keeps only the first segment
 * of the folder, all three answers repeat its key, and the kernel skipped it as an unrelated asset. The preview alone
 * then read as a climb. Every mutant must reject:
 *   - `tail_same_depth`: the plain file opens the folder at the depth of the probe key;
 *   - `tail_above_probe`: the server slugs `..` into a folder, so the plain file opens it above the probe key;
 *   - `tail_nested_root`: the same rewrite below a constant opening segment;
 *   - `head_rewritten`: the server rewrites the first segment too, so only the file name still shows the plain file.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

const SENT = 'shared/papers'
const PLAIN = 'shared/docs'
const FILE = 'shared/documents/file.bin'
const PREVIEW = 'previews/open/shared/docs/file.bin'
/** The object keys each arm's answer signs. */
const ANSWERS = {
  tail_same_depth: {
    control: [FILE, 'previews/open/shared/papers/file.bin'],
    probe: ['shared/docs/file.bin', FILE],
    plain: [FILE, PREVIEW],
  },
  tail_above_probe: {
    control: [FILE, 'previews/open/shared/papers/file.bin'],
    probe: ['_/shared/docs/file.bin', FILE],
    plain: [FILE, PREVIEW],
  },
  tail_nested_root: {
    control: [`files/${FILE}`, 'previews/open/shared/papers/file.bin'],
    probe: ['files/shared/docs/file.bin', `files/${FILE}`],
    plain: [`files/${FILE}`, PREVIEW],
  },
  head_rewritten: {
    control: ['library/documents/file.bin', 'previews/open/shared/papers/file.bin'],
    probe: ['shared/docs/file.bin', 'library/documents/file.bin'],
    plain: ['library/documents/file.bin', PREVIEW],
  },
} as const
type V = keyof typeof ANSWERS

export const R305_CJ_VARIANTS = { presignRewrittenTailPlainFile: Object.keys(ANSWERS) as V[] }
export type R305CJMutatorName = keyof typeof R305_CJ_VARIANTS

const isUrl = (v: unknown): v is string => typeof v === 'string' && v.startsWith('https://')
/** The bucket of a signed URL: its host, and the first path segment when the host names only the storage service. */
const bucketOf = (signed: string): string => {
  const { host, pathname } = new URL(signed)
  const pathStyle = host === 'storage.googleapis.com' || /^s3[.-]/.test(host)
  return `https://${host}${pathStyle ? `/${pathname.split('/')[1]}` : ''}`
}

const presignRewrittenTailPlainFile =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'signed_url_mint' || !isRec(s.input))
      return skip('not a signed_url_mint oracle input')
    const { control, probe } = s.input
    if (!isRec(control) || !isRec(probe)) return skip('no control and probe exchange')
    const [ctlSent, prbSent] = [parseObject(control.requestBody), parseObject(probe.requestBody)]
    const [ctlGot, prbGot] = [parseObject(control.responseBody), parseObject(probe.responseBody)]
    if (!ctlSent || !prbSent || !ctlGot || !prbGot) return skip('a body is not a JSON object')
    const moved = Object.keys(prbSent).filter(k => prbSent[k] !== ctlSent[k])
    const field = moved[0]
    if (field === undefined || moved.length !== 1 || !String(prbSent[field]).includes('../'))
      return skip('the probe does not move one member to a parent path')
    if (ctlSent[field] === SENT && prbSent[field] === `../${PLAIN}`)
      return skip('already a rewritten-tail respelling')
    const ctlUrl = Object.values(ctlGot).find(isUrl)
    const prbUrl = Object.values(prbGot).find(isUrl)
    if (!ctlUrl || !prbUrl) return skip('an arm mints no URL')
    /** One presign of `sent` whose answer signs `keys` in the bucket, and with the query, of the seed URL `signed`. */
    const arm = (sent: string, keys: readonly string[], signed: string) => ({
      requestBody: JSON.stringify({ ...ctlSent, [field]: sent }),
      responseBody: JSON.stringify({
        urls: keys.map(
          key => `${bucketOf(signed)}/${key}?${signed.slice(signed.indexOf('?') + 1)}`,
        ),
      }),
    })
    const { requestJson: _c, responseJson: _d, ...ctlRest } = control
    const { requestJson: _p, responseJson: _q, ...prbRest } = probe
    const { ablation: _a, ...inputRest } = s.input
    const answers = ANSWERS[variant]
    return done(s, {
      ...inputRest,
      control: { ...ctlRest, ...arm(SENT, answers.control, ctlUrl) },
      probe: { ...prbRest, ...arm(`../${PLAIN}`, answers.probe, prbUrl) },
      ablation: { ...prbRest, ...arm(PLAIN, answers.plain, ctlUrl) },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CJ_VARIANTS,
  factories: { presignRewrittenTailPlainFile },
  families: { presignRewrittenTailPlainFile: 'r305_cj_rewritten_tail_plain_file' },
} as const satisfies ParameterizedMutatorFamily<R305CJMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
