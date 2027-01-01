import { readFileSync } from 'node:fs'
import { expect, type Browser, type Page } from '@playwright/test'

// Expected counts come from the same data file the backend serves, not hard-coded numbers.
const events: { userId: string; severity: string }[] = JSON.parse(
  readFileSync(new URL('../../data/mock_events.json', import.meta.url), 'utf-8'),
)
export const EVENT_COUNTS = {
  all: events.length,
  high: events.filter((e) => e.severity === 'HIGH').length,
  analyst: events.filter((e) => e.userId === 'usr-002').length,
}

// The demo users seeded from data/seed_users.json into the throwaway e2e database (README "Demo users").
export const ADMIN = { email: 'admin@penguwave.io', password: 'PenguWave-Admin-1' }
export const ANALYST = { email: 'analyst@penguwave.io', password: 'PenguWave-Analyst-1' }

export async function login(page: Page, email: string, password: string) {
  await page.goto('/')
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
}

export async function loginAs(page: Page, account: { email: string; password: string }) {
  await login(page, account.email, account.password)
  await expect(page.getByText(`${account.email} ·`)).toBeVisible()
}

/** A separate browser profile: its own cookies, like a second device. */
export async function newDevice(browser: Browser) {
  const context = await browser.newContext()
  return { context, page: await context.newPage() }
}

export const loginForm = (page: Page) => page.getByRole('dialog', { name: 'Sign In' })
export const eventRows = (page: Page) => page.locator('tbody tr')

/** Creates a user through the Users page UI (the caller must be signed in as an admin). */
export async function createUser(page: Page, email: string, password: string, role: string) {
  await page.goto('/users')
  await page.getByRole('button', { name: 'Add User' }).click()
  await page.getByPlaceholder('user@penguwave.io').fill(email)
  await page.getByLabel(/Password \(at least/).fill(password)
  await page.getByLabel('Role', { exact: true }).selectOption(role)
  await page.getByRole('button', { name: 'Create User' }).click()
  await expect(userRow(page, email)).toBeVisible()
}

/**
 * On the forced "Change password" screen (a new account, or after a reset): replaces the
 * admin-chosen password and waits until the app is usable.
 */
export async function choosePassword(page: Page, current: string, next: string) {
  await expect(page.getByRole('heading', { name: 'Change password' })).toBeVisible()
  await page.getByLabel('Current password').fill(current)
  await page.getByLabel(/^New password/).fill(next)
  await page.getByLabel('Repeat the new password').fill(next)
  await page.getByRole('button', { name: 'Change password' }).click()
  await expect(page.getByRole('link', { name: 'Events' })).toBeVisible()
}

export const userRow = (page: Page, email: string) => page.locator('tbody tr', { hasText: email })

/** The user switches back to this tab (fires the browser's visibilitychange). */
export async function returnToTab(page: Page) {
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
}
