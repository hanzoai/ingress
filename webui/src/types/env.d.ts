import type { TestingLibraryMatchers } from '@testing-library/jest-dom/matchers'

declare global {
  interface ImportMetaEnv {
    readonly MODE?: string
    readonly NODE_ENV?: string
    readonly APP_BASE_URL?: string
    readonly APP_BASE_API_URL?: string
  }

  interface ImportMeta {
    readonly env: ImportMetaEnv
  }

  const __SCRIPT_VERIFICATION_WORKER_FILE__: string | undefined
}

declare module 'bun:test' {
  interface Matchers<T> extends TestingLibraryMatchers<typeof expect.stringContaining, T> {
    toIncludeMultiple(substrings: readonly string[]): void
    toBeTrue(): void
    toBeFalse(): void
  }
}
