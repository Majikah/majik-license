export interface StringSetComparisonOptions {
  /** Reject duplicates instead of comparing the unique members of each list. */
  readonly rejectDuplicates?: boolean;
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
      (new Set(left).size !== left.length || new Set(right).size !== right.length)) {
    return false;
  }
  const normalizedLeft = sortUniqueStrings(left);
  const normalizedRight = sortUniqueStrings(right);
  return normalizedLeft.length === normalizedRight.length &&
    normalizedLeft.every((value, index) => value === normalizedRight[index]);
}
