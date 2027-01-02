/** What a caller may put on the one list of files that have to go (`storage/store-files-to-remove.ts`). Every path is below the data folder. */
export interface FileToRemove {
  /** `path`: that file or folder. `credential`: the credential file with all files that stand beside it under its name. */
  readonly kind: 'path' | 'credential'
  readonly path: string
}

export interface FilesToRemovePort {
  /** Belongs in the transaction that deletes the rows. `durable`, outside one: the list is on the disk when this returns. */
  add(files: readonly FileToRemove[], options?: { readonly durable: boolean }): void
  /** In the transaction that stores the rows that name them: these files stay after all. */
  keep(files: readonly FileToRemove[]): void
  /** After that transaction: removes what is listed, or only `files` of it, and returns the paths that are still on disk. */
  remove(files?: readonly FileToRemove[]): string[]
}
