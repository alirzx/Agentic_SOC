'use client';

import { clsx } from 'clsx';
import type { ReactNode } from 'react';

/**
 * Small accessible tooltip wrapper: shows on pointer hover and keyboard focus.
 * The child stays focusable; the tooltip is exposed as role="tooltip".
 */
export function HoverTooltip({
  text,
  children,
  className,
  align = 'center',
  width = 'w-72',
}: {
  text: string;
  children: ReactNode;
  className?: string;
  align?: 'center' | 'left' | 'right';
  width?: string;
}) {
  return (
    <span className={clsx('group relative', className)}>
      {children}
      <span
        role="tooltip"
        className={clsx(
          'pointer-events-none invisible absolute top-full z-50 mt-2 rounded-lg border border-surface-border bg-surface-card p-2.5 text-left text-[11px] font-normal normal-case leading-relaxed tracking-normal text-fg-secondary opacity-0 shadow-xl transition-opacity group-hover:visible group-hover:opacity-100 group-focus-within:visible group-focus-within:opacity-100',
          width,
          align === 'right'
            ? 'right-0'
            : align === 'left'
              ? 'left-0'
              : 'left-1/2 -translate-x-1/2',
        )}
      >
        {text}
      </span>
    </span>
  );
}
