/** Shown when a page cannot load its data, so it never looks like it is still loading. */
export function LoadError({ error }: { error: Error | null }) {
  if (!error) return null;
  return (
    <div
      role="alert"
      className="rounded-lg border border-block/30 bg-block/10 px-4 py-3 text-[13px] text-block"
    >
      Couldn&apos;t load this data. {error.message}
    </div>
  );
}
