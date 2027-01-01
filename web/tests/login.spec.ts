import { expect, test } from '@playwright/test'

test('login waits for local work, fails closed and renews stale work on Enter', async ({page}) => {
  const challengePath = '**/api/login/challenge'
  let attempts = 0
  let challenges = 0
  let emptyRequests = true
  page.on('request', request => {
    if (request.url().endsWith('/api/login')) attempts++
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
  await worker.waitForEvent('close')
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
  resume()
  await expect(page.getByText('账号、密码或动态口令不正确')).toBeVisible()
  expect(challenges).toBe(before + 1)
  expect(emptyRequests).toBe(true)
  expect(attempts).toBe(1)
})
