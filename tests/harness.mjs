// Lädt workflows/audit-workflow.js und führt es mit nachgebauten Workflow-Hooks aus.
// So lassen sich Zusammenführen, Abstimmung und Fallbacks ohne echte Agents testen.
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
export const WORKFLOW_PATH = join(here, '..', 'workflows', 'audit-workflow.js')
export const HOOK_PATH = join(here, '..', 'hooks', 'netzsperre.mjs')

// Startet den Hook wie Claude Code: JSON auf stdin, Entscheidung als JSON auf stdout (oder nichts).
export function runHook(input) {
  const r = spawnSync(process.execPath, [HOOK_PATH], { input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8' })
  if (r.status !== 0) throw new Error(`Hook mit Status ${r.status}: ${r.stderr}`)
  return r.stdout ? JSON.parse(r.stdout) : null
}

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor

export function loadWorkflow() {
  const source = readFileSync(WORKFLOW_PATH, 'utf8')
  if (!/^export const meta = \{/m.test(source)) throw new Error('audit-workflow.js muss mit "export const meta = {" beginnen')
  const body = source.replace(/^export const meta = /m, 'const meta = ')
  return new AsyncFunction('args', 'agent', 'phase', 'log', 'parallel', 'pipeline', 'budget', body)
}

// Kennung für den Selbsttest der Netzwerk-Sperre, wie sie die Skill bei jedem Lauf mitgibt
export const TEST_NONCE = '0123456789abcdef0123456789abcdef'

// handler(call) bekommt { prompt, opts, label, agentType } und liefert das Ergebnis des Agents
// (Objekt, null) oder wirft. Zurück kommen das Ergebnis des Workflows, alle Aufrufe und die Logzeilen.
// Wie die Skill gibt runWorkflow lockNonce mit, außer args setzt es selbst (auch auf null, um es wegzulassen).
export async function runWorkflow(args, handler) {
  if (args && typeof args === 'object' && !Array.isArray(args) && !('lockNonce' in args)) args = { ...args, lockNonce: TEST_NONCE }
  const fn = loadWorkflow()
  const calls = []
  const logs = []
  let running = 0
  let maxRunning = 0
  const agent = async (prompt, opts = {}) => {
    const call = { prompt, opts, label: opts.label, agentType: opts.agentType }
    calls.push(call)
    running++
    maxRunning = Math.max(maxRunning, running)
    try {
      await new Promise(r => setTimeout(r, 1))
      return await handler(call)
    } finally {
      running--
    }
  }
  const parallel = thunks => Promise.all(thunks.map(t => Promise.resolve().then(t).catch(() => null)))
  const pipeline = () => { throw new Error('pipeline wird im Workflow nicht genutzt') }
  const budget = { total: null, spent: () => 0, remaining: () => Infinity }
  const result = await fn(args, agent, () => {}, m => logs.push(m), parallel, pipeline, budget)
  return { result, calls, logs, maxRunning }
}
