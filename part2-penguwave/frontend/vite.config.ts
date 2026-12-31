/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'

// The SPA renders event text written on machines an attacker may control. React renders it as
// text; this policy is the second layer: even injected markup could not load or run a script.
// The built page has no inline scripts or styles, so everything is 'self' only.
const CSP_DIRECTIVES = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
]
// frame-ancestors only works as a header (ignored in a <meta> tag); production's proxy sends it.
const CSP_HEADER = [...CSP_DIRECTIVES, "frame-ancestors 'none'"].join('; ')

/** Adds the CSP to the production build only: the dev server injects inline scripts for hot reload. */
function contentSecurityPolicy(): Plugin {
  return {
    name: 'content-security-policy',
    apply: 'build',
    transformIndexHtml: () => [
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP_DIRECTIVES.join('; ') },
        injectTo: 'head-prepend',
      },
    ],
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), contentSecurityPolicy()],
  server: {
    // The browser only ever talks to this origin; Vite forwards /api to the backend. One origin
    // means the SameSite=Strict session cookie just works and the backend needs no CORS at all.
    proxy: {
      // PENGUWAVE_API lets the end-to-end suite point at its own throwaway backend.
      '/api': process.env.PENGUWAVE_API ?? 'http://localhost:3001',
    },
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'], // e2e/ belongs to Playwright (npm run test:e2e)
  },
  preview: {
    // `npm run preview` serves the build the way production should: CSP as a real header.
    headers: {
      'Content-Security-Policy': CSP_HEADER,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    },
  },
})
