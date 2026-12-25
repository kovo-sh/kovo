/**
 * `kovo.action-pack/v1` (`FLEET-LEVERAGE-AUTOMATIONS: d`): the typed hand-off from a judge / foundry triage room
 * to the dispatcher. `scripts/action-pack-to-dag.mts` compiles one pack into partitioned `kovo-dispatch --dag`
 * manifests (non-kernel lane, R3-05 kernel lane, lease-blocked) plus one brief per item.
 *
 * Strict by construction: unknown keys fail, ids / streams are dispatch ids, `files` are concrete repo-relative
 * paths (no globs, no `..`, no absolute paths), and a kernel item must carry the rejecting FP pin its R3-05
 * reviewer will hold it to (`kernel: true` without `fpPin` is unrepresentable).
 */
import { z } from 'zod'

export const ACTION_PACK_SCHEMA_VERSION = 'kovo.action-pack/v1'

/** Same id grammar as `kovo-dispatch --dag` node ids (scripts/lib/kovo-dispatch-dag-manifest.mts ID_RE). */
const DISPATCH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const BAD_PATH_RE = /[*?[\]{}!\\]|^\/|(^|\/)\.\.?(\/|$)|\/$/

const dispatchId = z.string().regex(DISPATCH_ID_RE, 'must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}')
const text = z.string().trim().min(1)
const repoPath = z
  .string()
  .trim()
  .min(1)
  .refine(
    p => !BAD_PATH_RE.test(p),
    'must be a concrete repo-relative file path (no globs, .., or /x)',
  )

const itemBase = {
  id: dispatchId,
  stream: dispatchId,
  priority: z.enum(['p0', 'p1', 'p2', 'p3']),
  files: z.array(repoPath).min(1),
  title: text,
  why: text,
  goal: text,
  verification: text,
}

export const ActionPackItemV1Schema = z.discriminatedUnion('kernel', [
  z.strictObject({ ...itemBase, kernel: z.literal(false), fpPin: text.optional() }),
  z.strictObject({ ...itemBase, kernel: z.literal(true), fpPin: text }),
])

export const ActionPackV1Schema = z
  .strictObject({
    schemaVersion: z.literal(ACTION_PACK_SCHEMA_VERSION),
    waveId: dispatchId,
    requesterRoom: text,
    items: z.array(ActionPackItemV1Schema).min(1),
  })
  .superRefine((pack, ctx) => {
    for (const key of ['id', 'stream'] as const) {
      const seen = new Set<string>()
      pack.items.forEach((item, i) => {
        if (seen.has(item[key]))
          ctx.addIssue({ code: 'custom', path: ['items', i, key], message: `duplicate ${key}` })
        seen.add(item[key])
      })
    }
    pack.items.forEach((item, i) => {
      if (new Set(item.files).size !== item.files.length)
        ctx.addIssue({ code: 'custom', path: ['items', i, 'files'], message: 'duplicate file' })
    })
  })

export type ActionPackItemV1 = z.infer<typeof ActionPackItemV1Schema>
export type ActionPackV1 = z.infer<typeof ActionPackV1Schema>

/** Parse an untrusted pack; throws one Error naming every issue as `path: message`. */
export function parseActionPack(raw: unknown): ActionPackV1 {
  const res = ActionPackV1Schema.safeParse(raw)
  if (res.success) return res.data
  const lines = res.error.issues.map(i => `  ${i.path.join('.') || '(root)'}: ${i.message}`)
  throw new Error(`invalid ${ACTION_PACK_SCHEMA_VERSION} pack:\n${lines.join('\n')}`)
}
