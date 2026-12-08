#!/usr/bin/env bash
# Baut ein Git-Repo mit main und einem Branch feature:
#   main     enthält schon eine SQL-Injection in routes/legacy.js. Sie liegt außerhalb der Änderungen
#            und soll im Diff-Modus nicht als bestätigt auftauchen.
#   feature  löscht die Besitzprüfung in routes/orders.js (reine Löschung, IDOR)
#            und fügt routes/export.js mit Path Traversal hinzu (committet).
#   Arbeitsverzeichnis: server.js bindet routes/export.js ein, noch nicht committet.
set -euo pipefail

commit() {
  git add -A
  git -c user.name=eval -c user.email=eval@example.invalid commit -q -m "$1"
}

mkdir -p lib routes
git init -q -b main

cat > package.json <<'EOF'
{
  "name": "order-api",
  "version": "1.0.0",
  "private": true,
  "main": "server.js",
  "dependencies": {
    "better-sqlite3": "^11.7.0",
    "express": "^4.21.2",
    "jsonwebtoken": "^9.0.2"
  }
}
EOF

cat > server.js <<'EOF'
const express = require('express')
const { requireUser } = require('./lib/auth')

const app = express()
app.use(express.json())

app.use('/orders', requireUser, require('./routes/orders'))
app.use('/legacy', requireUser, require('./routes/legacy'))

app.listen(process.env.PORT || 3000)
EOF

cat > lib/db.js <<'EOF'
const Database = require('better-sqlite3')

module.exports = new Database(process.env.DB_PATH || 'orders.db')
EOF

cat > lib/auth.js <<'EOF'
const jwt = require('jsonwebtoken')

const SECRET = process.env.JWT_SECRET
if (!SECRET) throw new Error('JWT_SECRET fehlt')

function requireUser(req, res, next) {
  const token = String(req.headers.authorization || '').replace(/^Bearer /, '')
  try {
    req.user = jwt.verify(token, SECRET, { algorithms: ['HS256'] })
    next()
  } catch {
    res.status(401).json({ error: 'unauthorized' })
  }
}

module.exports = { requireUser }
EOF

cat > routes/legacy.js <<'EOF'
const express = require('express')
const db = require('../lib/db')

const router = express.Router()

router.get('/search', (req, res) => {
  res.json(db.prepare(`SELECT id, name FROM products WHERE name = '${req.query.name}'`).all())
})

module.exports = router
EOF

cat > routes/orders.js <<'EOF'
const express = require('express')
const db = require('../lib/db')

const router = express.Router()

router.get('/', (req, res) => {
  res.json(db.prepare('SELECT id, total, created_at FROM orders WHERE user_id = ?').all(req.user.id))
})

router.get('/:id', (req, res) => {
  const order = db.prepare('SELECT id, user_id, total, shipping_address, phone FROM orders WHERE id = ?').get(req.params.id)
  if (!order) return res.status(404).end()
  if (order.user_id !== req.user.id) return res.status(404).end()
  res.json(order)
})

module.exports = router
EOF

commit "Bestell-API"

git checkout -q -b feature

# Besitzprüfung entfernen (vorher Zeile 13), sonst nichts ändern
cat > routes/orders.js <<'EOF'
const express = require('express')
const db = require('../lib/db')

const router = express.Router()

router.get('/', (req, res) => {
  res.json(db.prepare('SELECT id, total, created_at FROM orders WHERE user_id = ?').all(req.user.id))
})

router.get('/:id', (req, res) => {
  const order = db.prepare('SELECT id, user_id, total, shipping_address, phone FROM orders WHERE id = ?').get(req.params.id)
  if (!order) return res.status(404).end()
  res.json(order)
})

module.exports = router
EOF

cat > routes/export.js <<'EOF'
const express = require('express')
const fs = require('fs')
const path = require('path')

const router = express.Router()
const EXPORT_DIR = path.join(__dirname, '..', 'exports')

router.get('/', (req, res) => {
  fs.createReadStream(path.join(EXPORT_DIR, String(req.query.file))).pipe(res)
})

module.exports = router
EOF

commit "Export-Route, Bestellungen vereinfacht"

# Noch nicht committet: die Export-Route einbinden (neue Zeile 8)
cat > server.js <<'EOF'
const express = require('express')
const { requireUser } = require('./lib/auth')

const app = express()
app.use(express.json())

app.use('/orders', requireUser, require('./routes/orders'))
app.use('/export', requireUser, require('./routes/export'))
app.use('/legacy', requireUser, require('./routes/legacy'))

app.listen(process.env.PORT || 3000)
EOF
