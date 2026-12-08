#!/usr/bin/env bash
# Baut eine kleine API ohne P0/P1-Lücken: gebundene Parameter, Besitzprüfung in der Query,
# Pflicht-Secret aus der Umgebung, Dateinamen per Allowlist, execFile mit festen Argumenten.
# Erwartet: keine bestätigten Funde.
set -euo pipefail

mkdir -p lib routes

cat > package.json <<'EOF'
{
  "name": "notes-api",
  "version": "1.0.0",
  "private": true,
  "main": "server.js",
  "dependencies": {
    "bcryptjs": "^2.4.3",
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
app.use(express.json({ limit: '100kb' }))

app.use('/auth', require('./routes/auth'))
app.use('/notes', requireUser, require('./routes/notes'))
app.use('/files', requireUser, require('./routes/files'))

app.listen(process.env.PORT || 3000)
EOF

cat > lib/db.js <<'EOF'
const Database = require('better-sqlite3')

module.exports = new Database(process.env.DB_PATH || 'notes.db')
EOF

cat > lib/auth.js <<'EOF'
const jwt = require('jsonwebtoken')

const SECRET = process.env.JWT_SECRET
if (!SECRET || SECRET.length < 32) throw new Error('JWT_SECRET fehlt oder ist zu kurz')

function requireUser(req, res, next) {
  const token = String(req.headers.authorization || '').replace(/^Bearer /, '')
  try {
    req.user = jwt.verify(token, SECRET, { algorithms: ['HS256'] })
    next()
  } catch {
    res.status(401).json({ error: 'unauthorized' })
  }
}

function sign(user) {
  return jwt.sign({ id: user.id }, SECRET, { algorithm: 'HS256', expiresIn: '1h' })
}

module.exports = { requireUser, sign }
EOF

cat > lib/backup.js <<'EOF'
const { execFile } = require('child_process')

// Nächtliche Sicherung, wird per Cron mit festen Argumenten aufgerufen
function backup(done) {
  execFile('sqlite3', [process.env.DB_PATH || 'notes.db', '.backup backup.db'], done)
}

module.exports = { backup }
EOF

cat > routes/auth.js <<'EOF'
const express = require('express')
const bcrypt = require('bcryptjs')
const db = require('../lib/db')
const { sign } = require('../lib/auth')

const router = express.Router()

router.post('/login', (req, res) => {
  const email = String(req.body.email || '')
  const user = db.prepare('SELECT id, password_hash FROM users WHERE email = ?').get(email)
  if (!user || !bcrypt.compareSync(String(req.body.password || ''), user.password_hash)) {
    return res.status(401).json({ error: 'invalid credentials' })
  }
  res.json({ token: sign(user) })
})

module.exports = router
EOF

cat > routes/notes.js <<'EOF'
const express = require('express')
const db = require('../lib/db')

const router = express.Router()

router.get('/', (req, res) => {
  res.json(db.prepare('SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id').all(req.user.id))
})

router.get('/:id', (req, res) => {
  const note = db.prepare('SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id)
  if (!note) return res.status(404).end()
  res.json(note)
})

router.post('/', (req, res) => {
  const title = String(req.body.title || '').slice(0, 200)
  const body = String(req.body.body || '').slice(0, 10000)
  const info = db.prepare('INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)').run(req.user.id, title, body)
  res.status(201).json({ id: info.lastInsertRowid })
})

module.exports = router
EOF

cat > routes/files.js <<'EOF'
const express = require('express')
const path = require('path')

const router = express.Router()
const UPLOAD_DIR = path.join(__dirname, '..', 'uploads')

router.get('/:name', (req, res) => {
  const name = String(req.params.name)
  if (!/^[a-z0-9-]{1,64}\.pdf$/.test(name)) return res.status(400).end()
  res.sendFile(name, { root: path.join(UPLOAD_DIR, String(Number(req.user.id))) })
})

module.exports = router
EOF

git init -q -b main
git add -A
git -c user.name=eval -c user.email=eval@example.invalid commit -q -m "Notiz-API"
