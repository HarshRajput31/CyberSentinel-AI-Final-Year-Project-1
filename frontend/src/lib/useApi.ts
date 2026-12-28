import { useCallback, useEffect, useState } from "react";

interface State<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
}

// Runs an async loader on mount (and when `deps` change). Returns state + reload.
// Optionally polls every `pollMs` milliseconds.
export function useApi<T>(
  loader: () => Promise<T>,
  deps: unknown[] = [],
  pollMs?: number,
): State<T> & { reload: () => void } {
  const [state, setState] = useState<State<T>>({ data: null, error: null, loading: true });

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const run = useCallback(loader, deps);

  useEffect(() => {
    let active = true;
    const fetchOnce = () => {
      run()
        .then((d) => active && setState({ data: d, error: null, loading: false }))
        .catch((e) =>
          active &&
          setState((s) => ({
            data: s.data,
            error: e instanceof Error ? e.message : "Request failed",
            loading: false,
          })),
        );
    };
    setState((s) => ({ ...s, loading: true }));
    fetchOnce();
    let timer: ReturnType<typeof setInterval> | undefined;
    if (pollMs) timer = setInterval(fetchOnce, pollMs);
    return () => {
      active = false;
      if (timer) clearInterval(timer);
    };
  }, [run, pollMs]);

  const reload = useCallback(() => {
    setState((s) => ({ ...s, loading: true }));
    run()
      .then((d) => setState({ data: d, error: null, loading: false }))
      .catch((e) =>
        setState((s) => ({
          data: s.data,
          error: e instanceof Error ? e.message : "Request failed",
          loading: false,
        })),
      );
  }, [run]);

  return { ...state, reload };
}
