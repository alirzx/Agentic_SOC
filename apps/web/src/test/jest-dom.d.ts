// Bind DOM matcher types to this workspace's Vitest module. With isolated pnpm
// dependencies, the augmentation from jest-dom can resolve a different Vitest
// peer instance than the one imported by our component tests. The runtime
// matchers are registered separately in setup.ts.
import type { TestingLibraryMatchers } from '@testing-library/jest-dom/matchers';
import 'vitest';

declare module 'vitest' {
  interface Assertion<T = any> extends TestingLibraryMatchers<any, T> {}
  interface AsymmetricMatchersContaining extends TestingLibraryMatchers<any, any> {}
}
