/**
 * The committed `<base>..HEAD` range `scripts/check-kernel-review.ts` judges: kernel membership, changed files, commit
 * messages and expedited signatures. The full review gate and its `--tp-twins-only` mode read it here, so both judge
 * the same facts. A failed git read throws `GateGitReadError`; the CLI exits fail-closed on it.
 */
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { isParityCorpusFile, resolveCommitBaseRef } from '../check-contract-change.ts'
import {
  KernelManifestError,
  loadKernelManifestStrict,
  parseKernelManifestText,
  readKernelManifestAtGitRef,
} from '../gen-kernel-manifest.ts'
import { gateGitRead } from './gate-git.mts'
import {
  type KernelEmitEquivalenceResult,
  partitionEmitEquivalentKernelFiles,
} from './kernel-emit-equivalence.ts'
import {
  type KernelFormatEquivalenceResult,
  partitionFormatEquivalentKernelFiles,
} from './kernel-format-equivalence.ts'
import {
  type ExpeditedSignatureAttestation,
  readExpeditedSignatureAttestations,
} from './override-attestation.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)))

export interface KernelManifestInfo {
  source: 'scripts/kernel-manifest.json'
  origin: 'root' | 'explicit' | 'tooling' | 'override'
  manifestPath: string
  files: ReadonlySet<string>
}

export interface KernelReviewRangeOptions {
  manifestPath?: string | null
  /** Add trusted merge-train lane paths to the manifest for this review. */
  widen?: readonly string[]
  rootDir?: string
  baseRef?: string | null
}

export interface KernelReviewRange {
  readonly rootDir: string
  readonly baseRef: string
  /** `<baseRef>..HEAD`. */
  readonly range: string
  /** The manifest at HEAD united with the base ref's own. */
  readonly protectedFiles: ReadonlySet<string>
  readonly changedFiles: readonly string[]
  readonly addedOrModifiedCorpusFiles: readonly string[]
  readonly corpusChanges: { readonly removedOrModified: string[]; readonly added: string[] }
  readonly commitMessages: string
  readonly expeditedSignatures: readonly ExpeditedSignatureAttestation[]
}

type KernelReviewRangeRead =
  | { readonly kind: 'manifest-error'; readonly error: KernelManifestError }
  /** HEAD is not ahead of the base. */
  | { readonly kind: 'empty'; readonly manifest: KernelManifestInfo }
  | {
      readonly kind: 'range'
      readonly manifest: KernelManifestInfo
      readonly range: KernelReviewRange
    }

export function normalizePath(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Load the confirmation-kernel file set from `scripts/kernel-manifest.json`. FAILS CLOSED: throws
 * `KernelManifestError` when the manifest is missing, unreadable, malformed, or empty.
 */
export function loadConfirmationKernelManifest(
  rootDir: string = REPO_ROOT,
  opts: { manifestPath?: string | null } = {},
): KernelManifestInfo {
  const { origin, manifestPath, files } = loadKernelManifestStrict(rootDir, {
    manifestPath: opts.manifestPath ?? null,
  })
  return { source: 'scripts/kernel-manifest.json', origin, manifestPath, files }
}

export function isKernelReviewProtectedFile(
  relPath: string,
  manifestFiles: ReadonlySet<string>,
): boolean {
  const norm = normalizePath(relPath)
  if (/(?:\.test|\.spec)\.[^./]+$/i.test(norm)) return false
  return manifestFiles.has(norm)
}

/** Splits the touched kernel files: format-equivalent first, then type-only / dead-export-deletion, else behavioral. */
export function splitKernelEdits(r: {
  readonly rootDir: string
  readonly baseRef: string | null
  readonly headRef: string
  readonly changedFiles: readonly string[]
  readonly protectedFiles: ReadonlySet<string>
}): { formatSplit: KernelFormatEquivalenceResult; emitSplit: KernelEmitEquivalenceResult } {
  const { rootDir, baseRef, headRef } = r
  const kernelFiles = r.changedFiles.filter(f => isKernelReviewProtectedFile(f, r.protectedFiles))
  const formatSplit = partitionFormatEquivalentKernelFiles({
    rootDir,
    baseRef,
    headRef,
    kernelFiles,
  })
  const emitSplit = partitionEmitEquivalentKernelFiles({
    rootDir,
    baseRef,
    headRef,
    kernelFiles: formatSplit.behavioral,
  })
  return { formatSplit, emitSplit }
}

export function readKernelReviewRange(opts: KernelReviewRangeOptions): KernelReviewRangeRead {
  const rootDir = resolve(opts.rootDir ?? REPO_ROOT)
  let manifest: KernelManifestInfo
  let protectedFiles: ReadonlySet<string>
  let baseRef: string | null
  try {
    // Loaded before base resolution: unknown kernel membership fails closed even when git reads fault.
    manifest = loadConfirmationKernelManifest(rootDir, { manifestPath: opts.manifestPath ?? null })
    if (opts.widen?.length) {
      const extra = parseKernelManifestText(
        JSON.stringify({ version: 1, files: opts.widen }),
        '--widen',
      )
      manifest = { ...manifest, files: new Set([...manifest.files, ...extra]) }
    }
    baseRef = resolveCommitBaseRef(rootDir, opts.baseRef ?? 'HEAD~1', true)
    // Union with the base ref's committed manifest: a branch cannot drop a file from the manifest
    // and edit it in the same range without review.
    const baseFiles = baseRef ? readKernelManifestAtGitRef(rootDir, baseRef) : null
    protectedFiles = baseFiles ? new Set([...manifest.files, ...baseFiles]) : manifest.files
  } catch (error) {
    if (error instanceof KernelManifestError) return { kind: 'manifest-error', error }
    throw error
  }
  if (!baseRef) return { kind: 'empty', manifest }

  const range = `${baseRef}..HEAD`
  // --no-renames: a rename must surface BOTH the old (possibly kernel) path and the new path.
  const nameStatus = gateGitRead(rootDir, ['diff', '--no-renames', '--name-status', range])
  const changedFiles: string[] = []
  const addedOrModifiedCorpusFiles: string[] = []
  const corpusChanges = { removedOrModified: [] as string[], added: [] as string[] }
  for (const line of nameStatus.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed) continue
    const parts = trimmed.split('\t')
    const status = parts[0] ?? ''
    const file = normalizePath(parts[parts.length - 1] ?? '')
    if (!file) continue
    changedFiles.push(file)
    if (!isParityCorpusFile(file)) continue
    if (!status.startsWith('D')) addedOrModifiedCorpusFiles.push(file)
    ;(status.startsWith('A') ? corpusChanges.added : corpusChanges.removedOrModified).push(file)
  }
  return {
    kind: 'range',
    manifest,
    range: {
      rootDir,
      baseRef,
      range,
      protectedFiles,
      changedFiles,
      addedOrModifiedCorpusFiles,
      corpusChanges,
      commitMessages: gateGitRead(rootDir, ['log', '--format=%B', range]),
      expeditedSignatures: readExpeditedSignatureAttestations(rootDir, range),
    },
  }
}
