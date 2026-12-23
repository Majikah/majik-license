function numericVersionParts(value: string): readonly bigint[] | undefined {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 128 ||
    !/^\d+(?:\.\d+)*$/.test(value)
  ) {
    return undefined;
  }
  return value.split(".").map((part) => BigInt(part));
}

/** Compare dotted numeric version strings without JavaScript number precision loss. */
export function compareNumericVersionStrings(left: string, right: string): number | undefined {
  const leftParts = numericVersionParts(left);
  const rightParts = numericVersionParts(right);
  if (!leftParts || !rightParts) return undefined;

  const length = Math.max(leftParts.length, rightParts.length);
  for (let index = 0; index < length; index += 1) {
    const leftPart = leftParts[index] ?? 0n;
    const rightPart = rightParts[index] ?? 0n;
    if (leftPart < rightPart) return -1;
    if (leftPart > rightPart) return 1;
  }
  return 0;
}
