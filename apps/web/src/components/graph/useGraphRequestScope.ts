'use client';

import { useLayoutEffect, useState } from 'react';

/** One request scope per mounted workspace/session or graph binding. */
export function useGraphRequestScope() {
  const [scope] = useState(() => {
    const controller = new AbortController();
    let active = true;
    return {
      controller,
      retain() { active = true; },
      release() {
        // Reject late results immediately, but allow React's synchronous
        // setup/cleanup/setup replay to reclaim this same scope and request.
        // Real unmounts use a different scope and still abort before the next task.
        active = false;
        queueMicrotask(() => {
          if (!active) controller.abort();
        });
      },
      assertActive() {
        controller.signal.throwIfAborted();
        if (!active) throw new DOMException('Graph scope was disposed', 'AbortError');
      },
    };
  });

  useLayoutEffect(() => {
    scope.retain();
    return scope.release;
  }, [scope]);

  return scope;
}
