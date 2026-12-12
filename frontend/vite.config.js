import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { transformWithEsbuild } from 'vite'
import { readFile } from 'node:fs/promises'

// Package the standalone console for FastAPI using the installed React runtime.
function offlineAttackerConsole() {
  const read = path => readFile(new URL(path, import.meta.url), 'utf8')
  return {
    name: 'offline-attacker-console',
    apply: 'build',
    async generateBundle() {
      const template = await read('../attacker-console/index.html')
      const jsx = template.match(/<script type="text\/babel">([\s\S]*?)<\/script>/)[1]
      const compiled = await transformWithEsbuild(jsx, 'attacker.jsx', { loader: 'jsx', jsx: 'transform' })
      const scripts = await Promise.all([
        read('./node_modules/react/umd/react.production.min.js'),
        read('./node_modules/react-dom/umd/react-dom.production.min.js')
      ])
      const source = template.replace(/<script src="https:\/\/cdnjs[^"]+"><\/script>/g, '')
        .replace(/<script type="text\/babel">[\s\S]*?<\/script>/, () =>
          [...scripts, compiled.code].map(code => '<script>' + code.replace(/<\/script/gi, '<\\/script') + '</script>').join('\n'))
      this.emitFile({ type: 'asset', fileName: 'attacker.html', source })
    }
  }
}

const backend = "127.0.0.1:" + (process.env.QFIDS_BACKEND_PORT || "8000")

export default defineConfig({
  plugins: [react(), offlineAttackerConsole()],
  server: {
    port: 5173,
    proxy: {
      '/api':       { target: 'http://' + backend, changeOrigin: true },
      '/honeypot':  { target: 'http://' + backend, changeOrigin: true },
      '/ws':        { target: 'ws://' + backend,   ws: true,
                      changeOrigin: true },
    },
  },
})
