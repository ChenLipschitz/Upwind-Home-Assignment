import { expect, test } from '@playwright/test'
import {
  ADMIN,
  ANALYST,
  choosePassword,
  EVENT_COUNTS,
  createUser,
  eventRows,
  login,
  loginAs,
  loginForm,
  newDevice,
  returnToTab,
  userRow,
} from './helpers'

// Each test is a scenario from the threat document, played in a real Chrome against the
// production build. They run in order on one backend and create the users they change.

test.describe('signed out', () => {
  test('only the login form is shown; pages and API stay closed', async ({ page }) => {
    await page.goto('/users')
    await expect(loginForm(page)).toBeVisible()
    await expect(page.getByRole('link', { name: 'Events' })).toHaveCount(0)
    await expect(page.locator('tbody tr')).toHaveCount(0)
    expect((await page.request.get('/api/events')).status()).toBe(401)
    expect((await page.request.get('/api/users')).status()).toBe(401)
  })

  test('unknown email and wrong password get the same message', async ({ page }) => {
    await login(page, 'nobody@penguwave.io', 'some-password-1')
    const unknown = await page.getByRole('alert').textContent()
    await login(page, ADMIN.email, 'wrong-password-1')
    await expect(page.getByRole('alert')).toHaveText(unknown!)
    expect(unknown).toBe('Invalid email or password')
  })
})

test.describe('admin', () => {
  test('sees every event, filters, searches and opens details', async ({ page }) => {
    await loginAs(page, ADMIN)
    await expect(eventRows(page)).toHaveCount(EVENT_COUNTS.all)
    await page.getByRole('combobox').selectOption('HIGH')
    await expect(eventRows(page)).toHaveCount(EVENT_COUNTS.high)
    await page.getByRole('combobox').selectOption('ALL')
    await page.getByPlaceholder('Search events...').fill('ssh')
    await expect(eventRows(page)).toHaveCount(2)
    await eventRows(page).first().click()
    await expect(page.locator('.event-detail h2')).toHaveText(/SSH/)
  })

  test('markup typed into search is shown as text and runs nothing', async ({ page }) => {
    const dialogs: string[] = []
    page.on('dialog', (dialog) => {
      dialogs.push(dialog.message())
      void dialog.dismiss()
    })
    await loginAs(page, ADMIN)
    const payload = '<img src=x onerror="alert(1)"><script>alert(2)</script>'
    await page.getByPlaceholder('Search events...').fill(payload)
    await expect(page.getByText(payload)).toBeVisible()
    await expect(page.locator('.page-container img, .page-container script')).toHaveCount(0)
    expect(dialogs).toEqual([])
  })

  test('session survives a reload; logout kills it on the server', async ({ page, browser }) => {
    await loginAs(page, ADMIN)
    await page.reload()
    await expect(page.getByText(`${ADMIN.email} ·`)).toBeVisible()
    const stolen = (await page.context().cookies()).find((c) => c.name === 'pw_session')!
    expect(stolen.httpOnly).toBe(true)
    expect(stolen.sameSite).toBe('Strict')
    expect(await page.evaluate(() => document.cookie)).not.toContain('pw_session')

    await page.getByRole('button', { name: 'Logout' }).click()
    await expect(loginForm(page)).toBeVisible()
    const attacker = await newDevice(browser)
    await attacker.context.addCookies([stolen])
    expect((await attacker.page.request.get('/api/auth/me')).status()).toBe(401)
    await attacker.context.close()
  })
})

test.describe('idle sign-out', () => {
  test('an unattended tab warns, then signs out at the idle limit, with no background requests', async ({ page }) => {
    test.setTimeout(120_000) // the e2e backend's idle limit is 1 minute
    await loginAs(page, ADMIN)
    await expect(eventRows(page)).toHaveCount(EVENT_COUNTS.all)

    const sent: string[] = []
    page.on('request', (request) => {
      if (request.url().includes('/api/')) sent.push(`${request.method()} ${new URL(request.url()).pathname}`)
    })
    // Nobody touches anything. The warning comes before the limit, then the sign-out.
    await expect(page.getByText('You will be signed out in a minute')).toBeVisible({ timeout: 70_000 })
    await expect(loginForm(page)).toBeVisible({ timeout: 30_000 })
    await expect(page.getByRole('status')).toHaveText('You were signed out because you were inactive.')
    await expect(page.locator('tbody tr')).toHaveCount(0) // the events are gone from the screen

    expect(sent).toEqual(['POST /api/auth/logout']) // no polling: only the sign-out itself
    expect((await page.request.get('/api/auth/me')).status()).toBe(401) // ended on the server too
  })
})

test.describe('analyst', () => {
  test('sees only assigned events; Users is hidden and refused', async ({ page }) => {
    await loginAs(page, ANALYST)
    await expect(eventRows(page)).toHaveCount(EVENT_COUNTS.analyst)
    await expect(page.getByRole('link', { name: 'Users' })).toHaveCount(0)
    await page.goto('/users') // non-admins are sent to the events page with a note
    await expect(page).toHaveURL(/\/events$/)
    await expect(page.getByRole('status')).toHaveText('Access forbidden: user management is for admins only.')
    expect((await page.request.get('/api/users')).status()).toBe(403)
    const create = await page.request.post('/api/users', {
      data: { email: 'sneaky@penguwave.io', password: 'sneaky-password-1', role: 'admin' },
    })
    expect(create.status()).toBe(403)
    const foreign = await page.request.get('/api/events/evt-002') // usr-001's event
    const missing = await page.request.get('/api/events/evt-999')
    expect([foreign.status(), await foreign.text()]).toEqual([missing.status(), await missing.text()])
  })
})

test.describe('user management', () => {
  test('create, reject duplicate, change role, disable (out as soon as they look), delete', async ({
    page,
    browser,
  }) => {
    const user = { email: 'e2e-analyst@penguwave.io', password: 'e2e-analyst2-pass' }
    await loginAs(page, ADMIN)
    await createUser(page, user.email, user.password, 'analyst')

    await page.getByRole('button', { name: 'Add User' }).click()
    await page.getByPlaceholder('user@penguwave.io').fill(user.email.toUpperCase())
    await page.getByLabel(/Password \(at least/).fill('another-long-password')
    await page.getByRole('button', { name: 'Create User' }).click()
    await expect(page.getByRole('alert')).toHaveText('A user with this email already exists')
    await page.getByRole('button', { name: 'Cancel' }).click()

    const device = await newDevice(browser)
    await loginAs(device.page, user)
    // The admin chose this password: nothing but the change form until the user picks their own.
    expect((await device.page.request.get('/api/events')).status()).toBe(403)
    await choosePassword(device.page, user.password, (user.password = 'e2e-analyst2-own-password'))
    await expect(eventRows(device.page)).toHaveCount(0) // a new analyst has no assigned events

    await userRow(page, user.email).getByRole('combobox').selectOption('viewer')
    await expect(userRow(page, user.email).getByRole('combobox')).toHaveValue('viewer')
    // The user comes back to their tab: one check notices the ended session and says why.
    await returnToTab(device.page)
    await expect(loginForm(device.page)).toBeVisible()
    await expect(device.page.getByRole('status')).toHaveText('Your session has ended. Please sign in again.')

    await loginAs(device.page, user)
    await userRow(page, user.email).getByRole('button', { name: 'Disable' }).click()
    await expect(userRow(page, user.email)).toContainText('disabled')
    await returnToTab(device.page)
    await expect(loginForm(device.page)).toBeVisible() // disabled: out as soon as they look
    await login(device.page, user.email, user.password)
    await expect(device.page.getByRole('alert')).toHaveText('Invalid email or password')

    page.once('dialog', (dialog) => void dialog.accept())
    await userRow(page, user.email).getByRole('button', { name: 'Delete' }).click()
    await expect(userRow(page, user.email)).toHaveCount(0)
    await device.context.close()
  })

  test('an admin resets a password: the user is signed out and must choose a new one', async ({ page, browser }) => {
    await loginAs(page, ADMIN)
    const user = { email: 'e2e-reset@penguwave.io', password: 'e2e-reset-first-pw' }
    await createUser(page, user.email, user.password, 'analyst')
    const device = await newDevice(browser)
    await loginAs(device.page, user)
    await choosePassword(device.page, user.password, 'e2e-reset-own-password')

    await userRow(page, user.email).getByRole('button', { name: 'Reset password' }).click()
    await page.getByLabel(/Temporary password/).fill('e2e-reset-temporary')
    await page.getByRole('button', { name: 'Reset password' }).first().click()
    await expect(page.getByRole('status')).toContainText(`Password reset for ${user.email}`)
    await expect(userRow(page, user.email)).toContainText('must change password')

    await returnToTab(device.page)
    await expect(loginForm(device.page)).toBeVisible() // every session of theirs ended
    await login(device.page, user.email, 'e2e-reset-own-password')
    await expect(device.page.getByRole('alert')).toHaveText('Invalid email or password')
    await loginAs(device.page, { ...user, password: 'e2e-reset-temporary' })
    await choosePassword(device.page, 'e2e-reset-temporary', 'e2e-reset-second-own-pw')
    await device.context.close()
  })

  test('a user changes their own password; their other devices are signed out', async ({ browser }) => {
    const here = await newDevice(browser)
    const there = await newDevice(browser)
    await loginAs(here.page, ANALYST)
    await loginAs(there.page, ANALYST)
    await here.page.getByRole('link', { name: 'Change password' }).click()
    await here.page.getByLabel('Current password').fill(ANALYST.password)
    await here.page.getByLabel(/^New password/).fill('e2e-analyst-changed-pw')
    await here.page.getByLabel('Repeat the new password').fill('e2e-analyst-changed-pw')
    await here.page.getByRole('button', { name: 'Change password' }).click()
    await expect(here.page.getByRole('status')).toHaveText('Password changed. Your other sessions were signed out.')
    await returnToTab(there.page)
    await expect(loginForm(there.page)).toBeVisible()

    // Put the seeded password back for the tests that follow.
    await here.page.getByLabel('Current password').fill('e2e-analyst-changed-pw')
    await here.page.getByLabel(/^New password/).fill(ANALYST.password)
    await here.page.getByLabel('Repeat the new password').fill(ANALYST.password)
    await here.page.getByRole('button', { name: 'Change password' }).click()
    await expect(here.page.getByRole('status')).toHaveText('Password changed. Your other sessions were signed out.')
    await here.context.close()
    await there.context.close()
  })

  test('admin cannot change or delete their own account', async ({ page }) => {
    await loginAs(page, ADMIN)
    await page.goto('/users')
    const me = userRow(page, ADMIN.email)
    await expect(me.getByRole('combobox')).toBeDisabled()
    await expect(me.getByRole('button', { name: 'Delete' })).toBeDisabled()
    const users = await (await page.request.get('/api/users')).json()
    const myId = users.find((u: { email: string }) => u.email === ADMIN.email).id
    expect((await page.request.patch(`/api/users/${myId}`, { data: { role: 'viewer' } })).status()).toBe(400)
    expect((await page.request.delete(`/api/users/${myId}`)).status()).toBe(400)
  })

  test('an admin demoted while signed in on two devices loses access on both', async ({ page, browser }) => {
    const second = { email: 'e2e-admin2@penguwave.io', password: 'e2e-admin2-password' }
    await loginAs(page, ADMIN)
    await createUser(page, second.email, second.password, 'admin')

    const laptop = await newDevice(browser)
    const phone = await newDevice(browser)
    await loginAs(laptop.page, second)
    await choosePassword(laptop.page, second.password, (second.password = 'e2e-admin2-own-password'))
    for (const device of [laptop, phone]) {
      if (device === phone) await loginAs(device.page, second)
      await expect(device.page.getByRole('link', { name: 'Users' })).toBeVisible()
    }

    await userRow(page, second.email).getByRole('combobox').selectOption('analyst')
    await expect(userRow(page, second.email).getByRole('combobox')).toHaveValue('analyst')
    for (const device of [laptop, phone]) {
      await device.page.goto('/users')
      await expect(loginForm(device.page)).toBeVisible()
      expect((await device.page.request.get('/api/users')).status()).toBe(401)
      await device.context.close()
    }

    page.once('dialog', (dialog) => void dialog.accept()) // clean up the extra admin
    await userRow(page, second.email).getByRole('button', { name: 'Delete' }).click()
    await expect(userRow(page, second.email)).toHaveCount(0)
  })
})

test.describe('attacks', () => {
  // A hidden form on the attacker's page auto-submits a cross-origin POST to /api/auth/logout
  // (a real write route that needs no body). Logout is the target because its effect is easy to
  // check: if the attack worked, the admin's session would be gone.
  // (Top-level, not in an iframe: the API forbids framing, so a framed response is never loaded.)
  const attackPage = (target: string) => `<!doctype html>
    <form id="attack" action="${target}/api/auth/logout" method="POST" enctype="text/plain"></form>
    <script>document.getElementById('attack').submit()</script>`

  for (const attacker of [
    // Another port of localhost is the *same site*: SameSite=Strict still sends the cookie, so
    // only the server's Origin check stands in the way. This variant fails if that check is removed.
    { name: 'same-site page on another port (only the server Origin check can stop it)', origin: 'http://localhost:4198' },
    // A different site: the browser itself withholds the SameSite=Strict cookie.
    { name: 'cross-site page (SameSite plus the Origin check)', origin: 'http://evil.test' },
  ]) {
    test(`CSRF from a ${attacker.name} is refused`, async ({ page }) => {
      await loginAs(page, ADMIN)
      const evil = await page.context().newPage()
      await evil.route(`${attacker.origin}/**`, (route) =>
        route.fulfill({ contentType: 'text/html', body: attackPage('http://localhost:4199') }),
      )
      const attack = evil.waitForResponse((response) => response.url().endsWith('/api/auth/logout'))
      await evil.goto(`${attacker.origin}/`)
      const response = await attack // the forged request really was sent...
      expect(response.request().method()).toBe('POST')
      expect(response.status()).toBe(403) // ...and the server refused it
      expect(await response.text()).toContain('Cross-site request rejected')
      expect((await page.request.get('/api/auth/me')).status()).toBe(200) // the admin is still signed in
      await evil.close()
    })
  }

  test('repeated wrong passwords are throttled', async ({ page }) => {
    for (let attempt = 1; attempt <= 5; attempt++) {
      await login(page, 'locked-e2e@penguwave.io', `wrong-password-${attempt}`)
      await expect(page.getByRole('alert')).toHaveText('Invalid email or password')
    }
    await login(page, 'locked-e2e@penguwave.io', 'wrong-password-6')
    await expect(page.getByRole('alert')).toHaveText('Too many login attempts. Try again later.')
  })

  test('the production page has a strict CSP that blocks injected scripts', async ({ page }) => {
    const violations: string[] = []
    page.on('console', (message) => {
      if (message.text().includes('Content Security Policy')) violations.push(message.text())
    })
    const response = await page.goto('/')
    const csp = response!.headers()['content-security-policy']
    expect(csp).toContain("script-src 'self'")
    expect(csp).toContain("frame-ancestors 'none'")
    await loginAs(page, ADMIN)
    await expect(eventRows(page)).toHaveCount(EVENT_COUNTS.all)
    expect(violations).toEqual([]) // the app itself needs nothing the policy forbids

    const ran = await page.evaluate(() => {
      const script = document.createElement('script')
      script.textContent = 'window.__injected = true'
      document.head.appendChild(script)
      return (window as unknown as { __injected?: boolean }).__injected === true
    })
    expect(ran).toBe(false)
  })

  test('API responses carry security headers, no secrets, and refuse huge bodies', async ({ page }) => {
    await loginAs(page, ADMIN)
    const users = await page.request.get('/api/users')
    const headers = users.headers()
    expect(headers['cache-control']).toBe('no-store')
    expect(headers['x-content-type-options']).toBe('nosniff')
    expect(headers['content-security-policy']).toContain("default-src 'none'")
    const body = await users.text()
    // The only password-related field is the must_change_password flag.
    for (const secret of ['argon2', '"password"', 'password_hash', 'token']) expect(body).not.toContain(secret)

    const huge = await page.request.post('/api/auth/login', {
      data: { email: 'a@b.io', password: 'x'.repeat(100_000) },
    })
    expect(huge.status()).toBe(413)
  })
})
