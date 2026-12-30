import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'

const ROOT_DIR = resolve(import.meta.dir, '..')
const PUBLIC_DIR = join(ROOT_DIR, 'public')
const STATIC_DIR = join(ROOT_DIR, 'static')

const isPreview = Bun.argv.includes('--preview')
const port = Number(process.env.PORT || (isPreview ? 4173 : 3000))

if (isPreview) {
  const server = Bun.serve({
    port,
    async fetch(req) {
      const url = new URL(req.url)
      const pathname = url.pathname === '/' ? '/index.html' : url.pathname
      const filePath = join(STATIC_DIR, pathname)
      if (existsSync(filePath)) {
        return new Response(Bun.file(filePath))
      }
      return new Response(Bun.file(join(STATIC_DIR, 'index.html')), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      })
    },
  })
  console.log(`WebUI preview server running at http://localhost:${server.port}`)
} else {
  const baseUrl = process.env.APP_BASE_URL || ''
  const baseApiUrl = process.env.APP_BASE_API_URL || '/v1/ingress'

  const buildDevBundle = async () => {
    const result = await Bun.build({
      entrypoints: [join(ROOT_DIR, 'src/index.tsx')],
      target: 'browser',
      format: 'esm',
      sourcemap: 'inline',
      define: {
        'import.meta.env.MODE': JSON.stringify('development'),
        'import.meta.env.NODE_ENV': JSON.stringify('development'),
        'import.meta.env.APP_BASE_URL': JSON.stringify(baseUrl),
        'import.meta.env.APP_BASE_API_URL': JSON.stringify(baseApiUrl),
        'process.env.NODE_ENV': JSON.stringify('development'),
        __SCRIPT_VERIFICATION_WORKER_FILE__: JSON.stringify(''),
      },
    })
    if (!result.success) {
      const msg = result.logs.map((l) => l.message).join('\n')
      throw new Error(msg)
    }
    return result.outputs[0]
  }

  const buildWorkerBundle = async () => {
    const result = await Bun.build({
      entrypoints: [join(ROOT_DIR, 'src/utils/workers/scriptVerificationWorker.ts')],
      target: 'browser',
      format: 'esm',
      sourcemap: 'inline',
    })
    if (!result.success) {
      const msg = result.logs.map((l) => l.message).join('\n')
      throw new Error(msg)
    }
    return result.outputs[0]
  }

  const server = Bun.serve({
    port,
    async fetch(req) {
      const url = new URL(req.url)
      const pathname = url.pathname

      if (pathname === '/src/index.tsx') {
        try {
          const bundle = await buildDevBundle()
          return new Response(bundle, {
            headers: { 'Content-Type': 'application/javascript; charset=utf-8' },
          })
        } catch (err) {
          return new Response(String(err), { status: 500 })
        }
      }

      if (pathname.endsWith('/scriptVerificationWorker.ts')) {
        try {
          const bundle = await buildWorkerBundle()
          return new Response(bundle, {
            headers: { 'Content-Type': 'application/javascript; charset=utf-8' },
          })
        } catch (err) {
          return new Response(String(err), { status: 500 })
        }
      }

      const publicFile = join(PUBLIC_DIR, pathname)
      if (pathname !== '/' && existsSync(publicFile)) {
        return new Response(Bun.file(publicFile))
      }

      return new Response(Bun.file(join(ROOT_DIR, 'index.dev.html')), {
        headers: { 'Content-Type': 'text/html; charset=utf-8' },
      })
    },
  })

  console.log(`WebUI dev server running at http://localhost:${server.port}`)
}
