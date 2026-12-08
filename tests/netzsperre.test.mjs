// Tests für hooks/netzsperre.mjs: der Hook wird wie von Claude Code mit JSON auf stdin gestartet.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { readFileSync, existsSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const HOOK = join(root, 'hooks', 'netzsperre.mjs')
const ADVISORY = 'security-audit:advisory-auditor'
const AUDITOR = 'security-audit:auditor'

function runHook(input) {
  const r = spawnSync(process.execPath, [HOOK], { input: typeof input === 'string' ? input : JSON.stringify(input), encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout ? JSON.parse(r.stdout) : null
}

function call(agentType, tool, toolInput) {
  return { hook_event_name: 'PreToolUse', agent_type: agentType, tool_name: tool, tool_input: toolInput }
}

const denied = out => out && out.hookSpecificOutput && out.hookSpecificOutput.permissionDecision === 'deny'

test('hooks.json zeigt auf das Skript und deckt WebFetch und WebSearch ab', () => {
  const config = JSON.parse(readFileSync(join(root, 'hooks', 'hooks.json'), 'utf8'))
  const entry = config.hooks.PreToolUse[0]
  assert.equal(entry.matcher, 'WebFetch|WebSearch')
  assert.match(entry.hooks[0].command, /\$\{CLAUDE_PLUGIN_ROOT\}\/hooks\/netzsperre\.mjs/)
  assert.ok(existsSync(HOOK))
})

test('Hauptsitzung und fremde Agents bleiben unberührt', () => {
  assert.equal(runHook({ tool_name: 'WebFetch', tool_input: { url: 'https://example.com' } }), null)
  assert.equal(runHook(call('general-purpose', 'WebFetch', { url: 'https://example.com' })), null)
  assert.equal(runHook(call('other-plugin:advisory-auditor', 'WebFetch', { url: 'https://example.com' })), null)
})

test('Advisory-Agent: Advisory-Seiten gehen durch', () => {
  for (const url of [
    'https://api.osv.dev/v1/query',
    'https://osv.dev/vulnerability/GHSA-abcd-1234-efgh',
    'https://github.com/advisories/GHSA-abcd-1234-efgh',
    'https://github.com/advisories?query=lodash',
    'https://api.github.com/advisories?affects=lodash',
    'https://nvd.nist.gov/vuln/detail/CVE-2024-0001',
    'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-0001',
  ]) assert.equal(runHook(call(ADVISORY, 'WebFetch', { url, prompt: 'p' })), null, url)
})

test('Advisory-Agent: alles andere wird gesperrt', () => {
  for (const url of [
    'https://example.com/?d=geheim',
    'https://github.com/angreifer/repo',
    'https://github.com/advisories/../angreifer',
    'https://github.com/advisoriesx',
    'http://osv.dev/vulnerability/X',
    'https://osv.dev.angreifer.example/',
    'https://nutzer:pw@osv.dev/',
    'https://osv.dev:8443/',
    'keine url',
  ]) {
    const out = runHook(call(ADVISORY, 'WebFetch', { url, prompt: 'p' }))
    assert.ok(denied(out), url)
    assert.match(out.hookSpecificOutput.permissionDecisionReason, /Gesperrt/)
  }
})

test('Advisory-Agent: WebSearch nur mit erlaubten allowed_domains', () => {
  assert.ok(denied(runHook(call(ADVISORY, 'WebSearch', { query: 'lodash 4.17.20 CVE' }))))
  assert.ok(denied(runHook(call(ADVISORY, 'WebSearch', { query: 'x', allowed_domains: ['osv.dev', 'example.com'] }))))
  assert.ok(denied(runHook(call(ADVISORY, 'WebSearch', { query: 'x', blocked_domains: ['example.com'] }))))
  assert.equal(runHook(call(ADVISORY, 'WebSearch', { query: 'x', allowed_domains: ['osv.dev', 'github.com', 'nvd.nist.gov'] })), null)
})

test('Auditor ohne Netzwerk: jeder Netzwerkaufruf wird gesperrt', () => {
  assert.ok(denied(runHook(call(AUDITOR, 'WebFetch', { url: 'https://osv.dev/' }))))
  assert.ok(denied(runHook(call(AUDITOR, 'WebSearch', { query: 'x', allowed_domains: ['osv.dev'] }))))
})

test('Sperr-Begründungen tragen den Marker, den der Workflow im Selbsttest erwartet', () => {
  const workflow = readFileSync(join(root, 'workflows', 'audit-workflow.js'), 'utf8')
  const hook = readFileSync(HOOK, 'utf8')
  const marker = /const LOCK_MARKER = '([^']+)'/.exec(workflow)[1]
  const host = /const LOCK_TEST_HOST = '([^']+)'/.exec(workflow)[1]
  assert.equal(/const MARKER = '([^']+)'/.exec(hook)[1], marker)
  assert.equal(/const LOCK_TEST_HOST = '([^']+)'/.exec(hook)[1], host)
  // .invalid löst nie auf: Greift der Hook nicht, verlässt der Selbsttest trotzdem nichts den Rechner
  assert.ok(host.endsWith('.invalid'), host)
  const url = `https://${host}/${NONCE}`
  for (const out of [
    runHook(call(ADVISORY, 'WebFetch', { url, prompt: 'Titel der Seite' })),
    runHook(call(ADVISORY, 'WebSearch', { query: 'x' })),
    runHook(call(AUDITOR, 'WebFetch', { url })),
  ]) {
    assert.ok(denied(out))
    assert.ok(out.hookSpecificOutput.permissionDecisionReason.startsWith(`${marker} `), out.hookSpecificOutput.permissionDecisionReason)
  }
})

const NONCE = '0123456789abcdef0123456789abcdef'
const proofOf = nonce => createHash('sha256').update(`[sa-netzsperre]${nonce}`).digest('hex').slice(0, 32)
const reasonOf = out => out.hookSpecificOutput.permissionDecisionReason

test('Selbsttest: Beleg aus der Kennung in der Adresse, direkt hinter dem Marker', () => {
  for (const nonce of [NONCE, 'f'.repeat(64)]) {
    for (const url of [`https://sperrtest.invalid/${nonce}`, `https://SPERRTEST.invalid/${nonce}/`]) {
      const out = runHook(call(ADVISORY, 'WebFetch', { url, prompt: 'Titel der Seite' }))
      assert.ok(reasonOf(out).startsWith(`[sa-netzsperre] Beleg ${proofOf(nonce)}. Gesperrt`), reasonOf(out))
    }
  }
})

test('Selbsttest: kein Beleg für andere Adressen, falsche Kennungen und WebSearch', () => {
  for (const url of [
    'https://sperrtest.invalid/',
    `https://sperrtest.invalid/${NONCE.slice(0, 31)}`,
    `https://sperrtest.invalid/${NONCE.toUpperCase()}`,
    `https://sperrtest.invalid/${NONCE}/x`,
    `https://sperrtest.invalid/?${NONCE}`,
    `https://anderer.invalid/${NONCE}`,
    `https://example.com/${NONCE}`,
  ]) {
    const out = runHook(call(ADVISORY, 'WebFetch', { url, prompt: 'p' }))
    assert.ok(denied(out), url)
    assert.doesNotMatch(reasonOf(out), /Beleg/, url)
  }
  const search = runHook(call(ADVISORY, 'WebSearch', { query: `https://sperrtest.invalid/${NONCE}` }))
  assert.doesNotMatch(reasonOf(search), /Beleg/)
})

test('Unlesbare Eingabe: kein Absturz, keine Entscheidung', () => {
  assert.equal(runHook('kein json'), null)
})
