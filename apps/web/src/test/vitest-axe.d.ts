// Type augmentation for `vitest-axe`'s `toHaveNoViolations` matcher.
//
// vitest-axe augments the legacy Vi.Assertion namespace. Bind the matcher to
// this workspace's Vitest Assertion<T> interface, as for the DOM matchers.
// setup.ts registers the matcher at runtime.

import 'vitest';

declare module 'vitest' {
  interface Assertion<T = any> {
    toHaveNoViolations(): void;
  }
  interface AsymmetricMatchersContaining {
    toHaveNoViolations(): void;
  }
}
