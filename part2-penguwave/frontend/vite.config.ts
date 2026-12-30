import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    // The browser only ever talks to this origin; Vite forwards /api to the backend. One origin
    // means the SameSite=Strict session cookie just works and the backend needs no CORS at all.
    proxy: {
      '/api': 'http://localhost:3001',
    },
  },
})
