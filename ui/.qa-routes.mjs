export default async function run(page, ui) {
  const routes = [
    ['Overview', '/'], ['Live Monitoring', '/monitoring'], ['Upload & Analyze', '/upload'],
    ['Findings', '/findings'], ['Alerts', '/alerts'], ['Threat Cases', '/cases'],
    ['Investigation', '/investigation'], ['Attack Graph', '/attack-graph'],
    ['Detection Analytics', '/analytics'], ['Reports', '/reports'], ['Settings', '/settings'],
  ]
  const results = []
  for (const [name, route] of routes) {
    await page.goto(`http://127.0.0.1:5173${route}`, { waitUntil: 'domcontentloaded' })
    await page.waitForFunction(() => document.querySelector('h1')?.textContent?.trim().length > 0, { timeout: 15000 }).catch(() => {})
    await page.waitForTimeout(800)
    const result = await page.evaluate(() => ({
      heading: document.querySelector('h1')?.textContent?.trim() || document.title,
      bodyChars: document.body.innerText.length,
      launcherCount: document.querySelectorAll('button[aria-label="Open SOC Prime assistant"]').length,
      panelOpen: Boolean(document.querySelector('[role="dialog"][aria-label="SOC Prime Investigation Assistant"]')),
      errorStates: document.querySelectorAll('[role="alert"]').length,
    }))
    results.push({ name, route, ...result })
  }
  await page.goto('http://127.0.0.1:5173/monitoring', { waitUntil: 'domcontentloaded' })
  await page.getByRole('button', { name: 'Open SOC Prime assistant' }).click()
  const opened = await page.getByRole('dialog', { name: 'SOC Prime Investigation Assistant' }).count()
  const minimize = page.getByRole('button', { name: 'Minimize assistant' })
  await minimize.click()
  const collapsed = await page.getByRole('button', { name: 'Open SOC Prime assistant' }).count()
  return { routes: results, widget: { opened: opened === 1, collapsedToLauncher: collapsed === 1 } }
}
