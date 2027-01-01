/** What the person reads when a delete is done but files remain. Nothing in the app lists these paths afterwards. */
export function leftOnDiskMessage(what: 'project' | 'run', leftOnDisk: readonly string[]): string {
  return `The ${what} was deleted, but this could not be removed from the disk. Remove it by hand: ${leftOnDisk.join(', ')}`
}
