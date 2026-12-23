/** Options controlling how string collections are compared. */
export interface StringSetComparisonOptions {
  /** Reject duplicates instead of comparing the unique members of each list. */
  readonly rejectDuplicates?: boolean;
}

/** Return whether every string occurs exactly once. */
export function hasUniqueStrings(values: readonly string[]): boolean {
  return new Set(values).size === values.length;
}

/** Return a frozen, lexically sorted array containing each string once. */
export function sortUniqueStrings(values: readonly string[]): readonly string[] {
  return Object.freeze([...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  ));
}

/** Compare string collections independent of order. Duplicate policy is explicit. */
export function equalStringSets(
  left: readonly string[],
  right: readonly string[],
  options: StringSetComparisonOptions = {},
): boolean {
  if (options.rejectDuplicates === true &&
      (!hasUniqueStrings(left) || !hasUniqueStrings(right))) {
    return false;
  }
  const normalizedLeft = sortUniqueStrings(left);
  const normalizedRight = sortUniqueStrings(right);
  return normalizedLeft.length === normalizedRight.length &&
    normalizedLeft.every((value, index) => value === normalizedRight[index]);
}
