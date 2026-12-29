import { useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

type ViewTransitionDoc = Document & {
  startViewTransition?: (cb: () => void) => { finished: Promise<void> };
};

export function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/**
 * Runs a React state update inside the View Transitions API wrapped with flushSync
 * when supported and reduced motion is off. Falls back cleanly otherwise.
 */
export function withViewTransition(update: () => void): void {
  if (typeof document === 'undefined' || prefersReducedMotion()) {
    update();
    return;
  }
  const doc = document as ViewTransitionDoc;
  if (typeof doc.startViewTransition !== 'function') {
    update();
    return;
  }
  try {
    const vt = doc.startViewTransition(() => {
      flushSync(update);
    }) as { finished?: Promise<void>; ready?: Promise<void> };
    vt?.finished?.catch(() => {});
    vt?.ready?.catch(() => {});
  } catch {
    update();
  }
}

/**
 * Smoothly counts an integer display value toward `target` (e.g. detection rate).
 * Instantly snaps under prefers-reduced-motion.
 */
export function useAnimatedNumber(target: number, durationMs = 320): number {
  const [display, setDisplay] = useState(target);
  const currentRef = useRef(target);

  useEffect(() => {
    const startVal = currentRef.current;
    if (startVal === target) return;
    if (prefersReducedMotion()) {
      currentRef.current = target;
      setDisplay(target);
      return;
    }

    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const t = Math.min(1, (now - startTime) / durationMs);
      // ease-out cubic matching enter feel
      const eased = 1 - Math.pow(1 - t, 3);
      const next = Math.round(startVal + (target - startVal) * eased);
      currentRef.current = next;
      setDisplay(next);
      if (t < 1) {
        rafId = requestAnimationFrame(tick);
      } else {
        currentRef.current = target;
        setDisplay(target);
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [target, durationMs]);

  return display;
}

/**
 * Saves the element that had focus when a dialog/sheet/panel opens and restores
 * focus to it when it closes.
 */
export function useFocusRestore(open: boolean): void {
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      prevFocusRef.current =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
    } else if (!open && wasOpenRef.current) {
      const el = prevFocusRef.current;
      prevFocusRef.current = null;
      if (el && el.isConnected) {
        requestAnimationFrame(() => {
          try {
            el.focus();
          } catch {
            /* ignore detached focus errors */
          }
        });
      }
    }
    wasOpenRef.current = open;
  }, [open]);
}
