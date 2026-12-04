/** Runs `load` now, then every `intervalMs` and whenever the window regains focus. Call it inside a
 * `useEffect` and call the returned function from the effect's cleanup to stop. */
export function pollWithFocus(load: () => void, intervalMs: number): () => void {
  load();
  const interval = setInterval(load, intervalMs);
  window.addEventListener("focus", load);
  return () => {
    clearInterval(interval);
    window.removeEventListener("focus", load);
  };
}
