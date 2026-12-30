import '@testing-library/jest-dom'

import { cleanup } from '@testing-library/react'
import { afterAll, afterEach, beforeAll, expect, mock } from 'bun:test'
import { fileURLToPath } from 'node:url'

import * as matchers from 'jest-extended'

import { server } from '../src/mocks/server'

const rawMatchers =
  (matchers as unknown as { default?: Record<string, unknown> }).default ??
  (matchers as unknown as Record<string, unknown>)
const fnMatchers = Object.fromEntries(
  Object.entries(rawMatchers).filter(([, fn]) => typeof fn === 'function'),
) as Parameters<typeof expect.extend>[0]

expect.extend(fnMatchers)

export class IntersectionObserver {
  root = null
  rootMargin = ''
  thresholds = []
  scrollMargin = ''

  disconnect() {
    return null
  }

  observe() {
    return null
  }

  takeRecords() {
    return []
  }

  unobserve() {
    return null
  }
}

class ResizeObserver {
  observe() {
    return null
  }
  unobserve() {
    return null
  }
  disconnect() {
    return null
  }
}

// Lightweight in-process Worker implementation so worker integration tests share
// the test process's mocked `fetch` without requiring external bundler plugins.
class InProcessWorker extends EventTarget {
  onmessage: ((event: MessageEvent) => void) | null = null
  onerror: ((event: ErrorEvent) => void) | null = null
  private terminated = false
  private workerSelf: Record<string, unknown>
  private ready: Promise<((event: MessageEvent) => unknown) | null>

  constructor(scriptUrl: string | URL) {
    super()
    const resolvedPath =
      scriptUrl instanceof URL && scriptUrl.protocol === 'file:'
        ? fileURLToPath(scriptUrl)
        : String(scriptUrl).startsWith('file://')
          ? fileURLToPath(String(scriptUrl))
          : String(scriptUrl)

    this.workerSelf = {
      onmessage: null,
      onerror: null,
      postMessage: (data: unknown) => {
        if (this.terminated) return
        queueMicrotask(() => {
          if (this.terminated) return
          const ev = new MessageEvent('message', { data })
          this.onmessage?.(ev)
          this.dispatchEvent(ev)
        })
      },
    }

    this.ready = this.loadWorker(resolvedPath)
  }

  private async loadWorker(modulePath: string): Promise<((event: MessageEvent) => unknown) | null> {
    const prevSelf = globalThis.self
    ;(globalThis as Record<string, unknown>).self = this.workerSelf
    try {
      // Cache-bust query ensures `self.onmessage` is re-registered for each Worker instance.
      const sep = modulePath.includes('?') ? '&' : '?'
      await import(`${modulePath}${sep}worker_instance=${Math.random().toString(36).slice(2)}`)
      return this.workerSelf.onmessage as ((event: MessageEvent) => unknown) | null
    } finally {
      ;(globalThis as Record<string, unknown>).self = prevSelf
    }
  }

  postMessage(data: unknown) {
    if (this.terminated) return
    this.ready
      .then(async (handler) => {
        if (this.terminated || !handler) return
        const prevSelf = globalThis.self
        ;(globalThis as Record<string, unknown>).self = this.workerSelf
        try {
          await handler(new MessageEvent('message', { data }))
        } finally {
          ;(globalThis as Record<string, unknown>).self = prevSelf
        }
      })
      .catch((error: unknown) => {
        if (this.terminated) return
        const ev = new ErrorEvent('error', {
          error,
          message: error instanceof Error ? error.message : String(error),
        })
        this.onerror?.(ev)
        this.dispatchEvent(ev)
      })
  }

  terminate() {
    this.terminated = true
  }
}

beforeAll(() => {
  globalThis.IntersectionObserver = IntersectionObserver as unknown as typeof globalThis.IntersectionObserver
  window.IntersectionObserver = IntersectionObserver as unknown as typeof window.IntersectionObserver

  globalThis.ResizeObserver = ResizeObserver as unknown as typeof globalThis.ResizeObserver
  window.ResizeObserver = ResizeObserver as unknown as typeof window.ResizeObserver

  globalThis.Worker = InProcessWorker as unknown as typeof Worker
  window.Worker = InProcessWorker as unknown as typeof Worker

  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    value: mock((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: mock(() => {}),
      removeListener: mock(() => {}),
      addEventListener: mock(() => {}),
      removeEventListener: mock(() => {}),
      dispatchEvent: mock(() => {}),
    })),
  })

  Object.defineProperty(window, 'scrollTo', {
    writable: true,
    value: mock(() => {}),
  })

  server.listen({ onUnhandledRequest: 'error' })
})

afterEach(() => {
  cleanup()
  server.resetHandlers()
})

afterAll(() => server.close())
