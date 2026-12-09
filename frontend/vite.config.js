import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const backend = "127.0.0.1:" + (process.env.QFIDS_BACKEND_PORT || "8000")

export default defineConfig({
  plugins: [react()],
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
