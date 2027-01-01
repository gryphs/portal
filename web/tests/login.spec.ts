import { expect, test } from '@playwright/test'

test('login waits for local work, fails closed and renews stale work on Enter', async ({page}) => {
  // Record only the chosen backend. The test must not capture credentials.
  await page.addInitScript(() => {
    window.Worker = class extends Worker {
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options)
        if (options?.name === 'Portal login') {
          this.addEventListener('message', e => {
            document.documentElement.dataset.loginWasm = String(e.data?.wasm)
          })
        }
      }
    }
  })
  const challengePath = '**/api/login/challenge'
  let submittedAt = 0
  let attempts = 0
  let challenges = 0
  let emptyRequests = true
  page.on('request', request => {
    if (request.url().endsWith('/api/login')) {
      attempts++
      submittedAt = performance.now()
    }
    if (request.url().endsWith('/api/login/challenge')) {
      challenges++
      emptyRequests &&= request.postData() === '{}'
    }
  })
  const now = Date.now()
  await page.clock.setFixedTime(now)
  await page.route('**/assets/login.worker-*.js', route => route.abort())
  await page.goto('/')
  const password = page.getByPlaceholder('输入密码')
  const submit = page.getByRole('button', {name:'登录', exact:true})
  await page.getByPlaceholder('输入平台账号').fill('pow-fixture')
  await password.fill('invalid test input')
  await password.press('Enter')
  await expect(page.getByText(/登录安全验证未完成/)).toBeVisible()
  expect(attempts).toBe(0)
  await expect(submit).toBeEnabled()
  await page.unroute('**/assets/login.worker-*.js')

  // Observe real worker completion, then simulate an idle tab. Only the
  // browser clock changes. The server verifies the replacement solution.
  const workerReady = page.waitForEvent('worker')
  await page.getByPlaceholder('输入平台账号').focus()
  const worker = await workerReady
  await worker.waitForEvent('close', {timeout: 30_000})
  await expect(page.locator('html')).toHaveAttribute('data-login-wasm', 'true')
  // Serve the identical embedded worker with WASM compilation disabled.
  const script = await page.evaluate(async url => (await fetch(url)).text(), worker.url())
  await page.route(worker.url(), route => route.fulfill({
    body: script, contentType: 'text/javascript', headers: {'Content-Security-Policy': "default-src 'none'"},
  }))
  const before = challenges
  await page.clock.setFixedTime(now + 125_000)
  let resume!: () => void
  const pause = new Promise<void>(resolve => { resume = resolve })
  await page.route(challengePath, async route => {
    await pause
    await route.continue()
  })
  await password.focus()
  await password.press('Enter')
  await expect(submit).toBeDisabled()
  expect(attempts).toBe(0)
  const releasedAt = performance.now()
  resume()
  await expect(page.getByText('账号、密码或动态口令不正确')).toBeVisible({timeout: 45_000})
  expect(submittedAt - releasedAt).toBeGreaterThanOrEqual(3500)
  await expect(page.locator('html')).toHaveAttribute('data-login-wasm', 'false')
  expect(challenges).toBe(before + 1)
  expect(emptyRequests).toBe(true)
  expect(attempts).toBe(1)
})
