const KEY = "a2a:reloaded-after-error";
const ONCE_IN_MS = 60_000;

/**
 * Loads the page again after an error, at most once a minute. Returns whether it does.
 *
 * A tab that was open while a new version was deployed mixes old code with new code, and
 * then crashes. Loading the page again fixes that. If the error is a real one, it comes
 * back at once, and the person gets to see it.
 */
export function reloadOnce(): boolean {
  try {
    const last = Number(sessionStorage.getItem(KEY) ?? 0);
    if (Date.now() - last < ONCE_IN_MS) return false;
    sessionStorage.setItem(KEY, String(Date.now()));
  } catch {
    return false; // without storage it could go on forever
  }
  window.location.reload();
  return true;
}
