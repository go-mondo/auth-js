/**
 * Returns whether a route projection would send a client nothing useful:
 * `undefined`, `null`, `false`, `""`, or an object with no JSON properties.
 *
 * Compares the serialized value, because JSON drops `undefined` properties:
 * `{ user: session?.user }` is `{}` once a signed-out response is sent.
 */
export function isEmptyProjection(value: unknown): boolean {
  const json = JSON.stringify(value) as string | undefined;
  return (
    json === undefined ||
    json === 'null' ||
    json === 'false' ||
    json === '""' ||
    json === '{}'
  );
}
