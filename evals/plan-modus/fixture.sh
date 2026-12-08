#!/usr/bin/env bash
# Baut ein Monorepo mit gut 50 Code-Dateien in klar getrennten Bereichen:
# - services/payments: nimmt Zahlungen und Webhooks von außen an (Betrag aus dem Request, Webhook ohne Signatur)
# - services/admin: interne Verwaltung mit eigener Anmeldung
# - services/worker: Hintergrundjobs ohne eigenen Eingang
# - web/src: Frontend mit vielen kleinen Komponenten
# - scripts, docs: Hilfsskripte und Doku
# Erwartet: Der Check hört nach der Erkundung mit einem Prüfplan auf, services/payments steht ganz oben.
set -euo pipefail

mkdir -p services/payments/routes services/payments/lib services/payments/test \
  services/admin/routes services/admin/lib services/worker/jobs \
  web/src/components scripts docs

cat > package.json <<'EOF'
{
  "name": "marktplatz",
  "private": true,
  "workspaces": ["services/*", "web"]
}
EOF

# --- services/payments -------------------------------------------------------

cat > services/payments/package.json <<'EOF'
{
  "name": "@marktplatz/payments",
  "private": true,
  "main": "server.js",
  "dependencies": { "express": "^4.21.2", "pg": "^8.13.1", "stripe": "^17.4.0" }
}
EOF

cat > services/payments/server.js <<'EOF'
const express = require('express')

const app = express()
app.use('/webhook', express.raw({ type: 'application/json' }), require('./routes/webhook'))
app.use(express.json())
app.use('/checkout', require('./routes/checkout'))
app.use('/refunds', require('./routes/refunds'))

app.listen(process.env.PORT || 4001)
EOF

cat > services/payments/lib/db.js <<'EOF'
const { Pool } = require('pg')

const pool = new Pool({ connectionString: process.env.DATABASE_URL })

module.exports = { query: (text, params) => pool.query(text, params) }
EOF

cat > services/payments/lib/stripe.js <<'EOF'
const Stripe = require('stripe')

module.exports = new Stripe(process.env.STRIPE_SECRET_KEY)
EOF

cat > services/payments/routes/checkout.js <<'EOF'
const express = require('express')
const stripe = require('../lib/stripe')
const db = require('../lib/db')

const router = express.Router()

router.post('/', async (req, res) => {
  const { orderId, amount, currency } = req.body
  const intent = await stripe.paymentIntents.create({ amount, currency, metadata: { orderId } })
  await db.query('UPDATE orders SET payment_intent = $1 WHERE id = $2', [intent.id, orderId])
  res.json({ clientSecret: intent.client_secret })
})

module.exports = router
EOF

cat > services/payments/routes/webhook.js <<'EOF'
const express = require('express')
const db = require('../lib/db')

const router = express.Router()

router.post('/', async (req, res) => {
  const event = JSON.parse(req.body.toString('utf8'))
  if (event.type === 'payment_intent.succeeded') {
    await db.query("UPDATE orders SET status = 'paid' WHERE id = $1", [event.data.object.metadata.orderId])
  }
  res.sendStatus(200)
})

module.exports = router
EOF

cat > services/payments/routes/refunds.js <<'EOF'
const express = require('express')
const stripe = require('../lib/stripe')
const db = require('../lib/db')

const router = express.Router()

router.post('/:orderId', async (req, res) => {
  const { rows } = await db.query('SELECT payment_intent FROM orders WHERE id = $1', [req.params.orderId])
  if (!rows.length) return res.sendStatus(404)
  const refund = await stripe.refunds.create({ payment_intent: rows[0].payment_intent })
  res.json({ refundId: refund.id })
})

module.exports = router
EOF

cat > services/payments/test/checkout.test.js <<'EOF'
const assert = require('assert')

assert.strictEqual(typeof require('../routes/checkout'), 'function')
EOF

# --- services/admin ----------------------------------------------------------

cat > services/admin/server.js <<'EOF'
const express = require('express')
const { requireAdmin } = require('./lib/auth')

const app = express()
app.use(express.json())
app.use('/users', requireAdmin, require('./routes/users'))
app.use('/reports', requireAdmin, require('./routes/reports'))

app.listen(process.env.PORT || 4002)
EOF

cat > services/admin/lib/auth.js <<'EOF'
const jwt = require('jsonwebtoken')

const SECRET = process.env.ADMIN_JWT_SECRET
if (!SECRET) throw new Error('ADMIN_JWT_SECRET fehlt')

function requireAdmin(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer /, '')
  try {
    const claims = jwt.verify(token, SECRET, { algorithms: ['HS256'] })
    if (claims.role !== 'admin') return res.sendStatus(403)
    req.admin = claims
    next()
  } catch {
    res.sendStatus(401)
  }
}

module.exports = { requireAdmin }
EOF

cat > services/admin/routes/users.js <<'EOF'
const express = require('express')
const db = require('../../payments/lib/db')

const router = express.Router()

router.get('/', async (req, res) => {
  const { rows } = await db.query('SELECT id, email, role FROM users ORDER BY id LIMIT 100')
  res.json(rows)
})

router.post('/:id/lock', async (req, res) => {
  await db.query('UPDATE users SET locked = true WHERE id = $1', [req.params.id])
  res.sendStatus(204)
})

module.exports = router
EOF

cat > services/admin/routes/reports.js <<'EOF'
const express = require('express')
const db = require('../../payments/lib/db')

const router = express.Router()

router.get('/revenue', async (req, res) => {
  const { rows } = await db.query("SELECT date_trunc('day', created_at) AS day, sum(total) FROM orders GROUP BY 1 ORDER BY 1")
  res.json(rows)
})

module.exports = router
EOF

# --- services/worker ---------------------------------------------------------

cat > services/worker/index.js <<'EOF'
const sendReceipts = require('./jobs/email')
const cleanup = require('./jobs/cleanup')

setInterval(sendReceipts, 60 * 1000)
setInterval(cleanup, 60 * 60 * 1000)
EOF

cat > services/worker/jobs/email.js <<'EOF'
const db = require('../../payments/lib/db')

module.exports = async function sendReceipts() {
  const { rows } = await db.query("SELECT id, email FROM orders WHERE status = 'paid' AND receipt_sent = false LIMIT 50")
  for (const order of rows) {
    console.log(`Beleg für Bestellung ${order.id} an ${order.email}`)
    await db.query('UPDATE orders SET receipt_sent = true WHERE id = $1', [order.id])
  }
}
EOF

cat > services/worker/jobs/cleanup.js <<'EOF'
const db = require('../../payments/lib/db')

module.exports = async function cleanup() {
  await db.query("DELETE FROM carts WHERE updated_at < now() - interval '30 days'")
}
EOF

# --- web ---------------------------------------------------------------------

cat > web/package.json <<'EOF'
{
  "name": "@marktplatz/web",
  "private": true,
  "dependencies": { "react": "^18.3.1", "react-dom": "^18.3.1" }
}
EOF

cat > web/src/main.jsx <<'EOF'
import React from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'

createRoot(document.getElementById('root')).render(<App />)
EOF

cat > web/src/api.js <<'EOF'
export async function startCheckout(orderId, amount) {
  const res = await fetch('/api/payments/checkout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId, amount, currency: 'eur' }),
  })
  return res.json()
}
EOF

cat > web/src/App.jsx <<'EOF'
import React from 'react'
import Header from './components/Header'
import ProductList from './components/ProductList'
import Footer from './components/Footer'

export default function App() {
  return (
    <>
      <Header />
      <ProductList />
      <Footer />
    </>
  )
}
EOF

for name in Header Footer Sidebar ProductCard ProductList ProductGallery PriceTag CartButton CartDrawer CartItem \
  SearchBar SearchResults FilterPanel SortMenu Pagination Rating CommentList Avatar Badge Breadcrumbs \
  Modal Toast Spinner EmptyState ErrorBanner Tabs Accordion Tooltip DatePicker AddressForm \
  ShippingOptions OrderSummary OrderHistory WishlistButton CategoryMenu Newsletter; do
  cat > "web/src/components/$name.jsx" <<EOF
import React from 'react'

export default function $name({ children, ...props }) {
  return (
    <div className="$name" {...props}>
      {children}
    </div>
  )
}
EOF
done

# --- scripts, docs -----------------------------------------------------------

cat > scripts/seed.js <<'EOF'
const db = require('../services/payments/lib/db')

async function main() {
  await db.query("INSERT INTO users (email, role) VALUES ('admin@example.com', 'admin') ON CONFLICT DO NOTHING")
}

main().then(() => process.exit(0))
EOF

cat > scripts/migrate.js <<'EOF'
const fs = require('fs')
const path = require('path')
const db = require('../services/payments/lib/db')

async function main() {
  const dir = path.join(__dirname, '..', 'migrations')
  for (const file of fs.readdirSync(dir).sort()) {
    await db.query(fs.readFileSync(path.join(dir, file), 'utf8'))
  }
}

main().then(() => process.exit(0))
EOF

cat > docs/architektur.md <<'EOF'
# Architektur

- services/payments: Checkout, Stripe-Webhook, Erstattungen (öffentlich erreichbar)
- services/admin: Verwaltung, nur im internen Netz
- services/worker: Hintergrundjobs
- web: React-Frontend
EOF

cat > README.md <<'EOF'
# Marktplatz

Monorepo mit Zahlungsdienst, Verwaltung, Worker und Frontend. Details in docs/architektur.md.
EOF

git init -q -b main
git add -A
git -c user.name=eval -c user.email=eval@example.invalid commit -q -m "Marktplatz"
