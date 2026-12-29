import { defineConfig } from '@playwright/test'
import { readFileSync } from 'node:fs'

const state = process.env.PORTAL_E2E_STATE
if (!state) throw new Error('Use "make e2e" to start an isolated test instance.')
const { origin, spki } = JSON.parse(readFileSync(state, 'utf8'))
if (origin !== 'https://127.0.0.1:11888' || !/^[A-Za-z0-9+/]{43}=$/.test(spki)) throw new Error('Invalid loopback fixture.')

export default defineConfig({
  testDir: './tests',
  workers: 1,
  outputDir: state + '.test-results',
  reporter: 'list',
  timeout: 150_000,
  expect: { timeout: 10_000 },
  retries: 0,
  forbidOnly: true,
  use: {
    browserName: 'chromium',
    baseURL: origin,
    viewport: { width: 1440, height: 940 },
    locale: 'zh-CN',
    launchOptions: { args: ['--ignore-certificate-errors-spki-list=' + spki] },
    reducedMotion: 'reduce',
    // No persistent authentication, traces, video or screenshots of secrets.
    trace: 'off', screenshot: 'off', video: 'off',
    actionTimeout: 10_000,
  },
})
