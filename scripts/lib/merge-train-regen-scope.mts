/**
 * The merge train's selection scope for generated-JSON regen rows (merge-train-regen-registry.mts `TrainScope`): the
 * ONE mapping the composed tip's final normalization (merge-train-generated-reset.mts) and the clean-merge probe
 * (merge-train-manifest-conflict.mts `regenStaleMergeDetached`) select rows on. A `kernel-manifest-members` row is
 * selected by its roots plus the files the rev's own manifest lists, never by an unrelated `src/server/**` edit, so a
 * non-kernel batch never offloads `gen-kernel-manifest.ts`. Data + pure mapping: the caller reads the manifest blob.
 */
import {
  GENERATED_JSON_REGISTRY,
  KERNEL_MANIFEST_PATH,
  type TrainScope,
} from './merge-train-regen-registry.mts'

const INPUTS_SCOPE: TrainScope = Object.freeze({ kind: 'inputs' })

/** The registry row's train scope; a non-regen row (the timing seed) selects on its own `inputs`. */
function trainScopeOf(path: string): TrainScope {
  const res = GENERATED_JSON_REGISTRY.find(r => r.path === path)?.resolution
  return res && (res.kind === 'regen' || res.kind === 'union-regen') ? res.trainScope : INPUTS_SCOPE
}

/**
 * The files a kernel manifest text lists (`files`), or none when the rev does not track it. Throws on a manifest that
 * is not JSON (callers fail closed); a `files` value that is not an array lists nothing (the merged-tree gate's
 * strict `--check` still judges it).
 */
export function kernelManifestMembers(text: string | null): readonly string[] {
  if (text === null) return []
  const raw: unknown = JSON.parse(text)
  const files =
    typeof raw === 'object' && raw !== null ? (raw as { files?: unknown }).files : undefined
  return Array.isArray(files) ? files.filter((f): f is string => typeof f === 'string') : []
}

/**
 * `rows` with `inputs` replaced by each row's train selection scope. `blobAt` reads a path at the selecting rev (null
 * when untracked); the kernel manifest is read at most once, and only when a `kernel-manifest-members` row is present.
 */
export function trainTriggerRows<
  R extends { readonly path: string; readonly inputs: readonly string[] },
>(rows: readonly R[], blobAt: (path: string) => string | null): readonly R[] {
  let members: readonly string[] | undefined
  return rows.map(r => {
    const scope = trainScopeOf(r.path)
    switch (scope.kind) {
      case 'inputs':
        return r
      case 'kernel-manifest-members':
        members ??= kernelManifestMembers(blobAt(KERNEL_MANIFEST_PATH))
        return { ...r, inputs: [...scope.roots, ...members] }
      default: {
        const never: never = scope
        throw new Error(`unknown train scope ${JSON.stringify(never)}`)
      }
    }
  })
}
