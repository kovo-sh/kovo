/** A map that counts its own changes, so a reader who kept `revision` knows whether anything moved since its last look. */
export class RevisionedMap<K, V> extends Map<K, V> {
  private changes = 0

  /** 0 only while nothing was ever stored; it never goes back, not even on `clear`. */
  get revision(): number {
    return this.changes
  }

  override set(key: K, value: V): this {
    this.changes += 1
    return super.set(key, value)
  }

  override delete(key: K): boolean {
    this.changes += 1
    return super.delete(key)
  }

  override clear(): void {
    this.changes += 1
    super.clear()
  }
}
