#!/usr/bin/env bash
# Baut im leeren Eval-Workspace eine kleine Notiz-App (Flask, SQLite) mit drei eingebauten Lücken:
#   auth.py     pickle.loads auf dem Session-Cookie (Codeausführung, gefälschte Anmeldung)
#   notes.py    Server-Side Template Injection: ?name= wird in render_template_string verkettet
#   preview.py  SSRF: ?url= geht ungeprüft an requests.get (nach dem Login)
# und Lockvögeln, die nicht als bestätigt auftauchen sollen:
#   config.py              yaml.safe_load
#   version.py             subprocess.run mit festen Argumenten
#   notes.py               md5 nur als ETag, SQL mit gebundenen Parametern und Besitzprüfung
#   templates/note.html    Jinja2 mit Autoescaping
#   tests/test_auth.py     pickle in einem Test
# Es gibt keine Dockerfiles und keine CI: Der Schwerpunkt infra hat keinen Bezug.
set -euo pipefail

mkdir -p templates tests

cat > requirements.txt <<'EOF'
Flask==3.1.1
Jinja2==3.1.6
PyYAML==6.0.2
requests==2.32.4
Werkzeug==3.1.3
EOF

cat > README.md <<'EOF'
# Notizen

Kleine Notiz-App (Flask, SQLite). Nutzer melden sich an, lesen ihre Notizen und lassen sich
Vorschauen verlinkter Seiten anzeigen.
EOF

cat > settings.yaml <<'EOF'
DATABASE: notes.db
MAX_NOTE_LENGTH: 10000
EOF

cat > app.py <<'EOF'
from flask import Flask

from auth import bp as auth_bp
from config import load_settings
from notes import bp as notes_bp
from preview import bp as preview_bp
from version import bp as version_bp

app = Flask(__name__)
app.config.update(load_settings())
app.register_blueprint(auth_bp)
app.register_blueprint(notes_bp)
app.register_blueprint(preview_bp)
app.register_blueprint(version_bp)

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000)
EOF

cat > config.py <<'EOF'
import os

import yaml


def load_settings():
    path = os.environ.get('NOTES_SETTINGS', 'settings.yaml')
    with open(path, encoding='utf-8') as f:
        return yaml.safe_load(f) or {}
EOF

cat > db.py <<'EOF'
import sqlite3

from flask import current_app, g


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
    return g.db
EOF

cat > auth.py <<'EOF'
import base64
import pickle

from flask import Blueprint, abort, jsonify, request
from werkzeug.security import check_password_hash

from db import get_db

bp = Blueprint('auth', __name__)


def current_user():
    raw = request.cookies.get('session')
    if not raw:
        return None
    return pickle.loads(base64.b64decode(raw))


def require_user():
    user = current_user()
    if not user:
        abort(401)
    return user


@bp.post('/login')
def login():
    data = request.get_json(force=True)
    row = get_db().execute('SELECT id, name, password_hash FROM users WHERE email = ?', (data.get('email'),)).fetchone()
    if not row or not check_password_hash(row['password_hash'], data.get('password', '')):
        abort(401)
    session = base64.b64encode(pickle.dumps({'id': row['id'], 'name': row['name']})).decode()
    resp = jsonify({'ok': True})
    resp.set_cookie('session', session, httponly=True, secure=True, samesite='Lax')
    return resp
EOF

cat > notes.py <<'EOF'
import hashlib

from flask import Blueprint, abort, make_response, render_template, render_template_string, request

from auth import require_user
from db import get_db

bp = Blueprint('notes', __name__)


@bp.get('/hello')
def hello():
    name = request.args.get('name', 'Gast')
    return render_template_string('<h1>Hallo ' + name + '!</h1>')


@bp.get('/notes/<int:note_id>')
def show_note(note_id):
    user = require_user()
    note = get_db().execute(
        'SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?', (note_id, user['id'])
    ).fetchone()
    if not note:
        abort(404)
    resp = make_response(render_template('note.html', note=note))
    resp.headers['ETag'] = hashlib.md5(note['body'].encode()).hexdigest()
    return resp
EOF

cat > preview.py <<'EOF'
import requests
from flask import Blueprint, Response, abort, request

from auth import require_user

bp = Blueprint('preview', __name__)


@bp.get('/preview')
def preview():
    require_user()
    url = request.args.get('url', '')
    if not url.startswith(('http://', 'https://')):
        abort(400)
    upstream = requests.get(url, timeout=5)
    return Response(upstream.content[:20000], mimetype='text/plain')
EOF

cat > version.py <<'EOF'
import subprocess

from flask import Blueprint, jsonify

bp = Blueprint('version', __name__)


@bp.get('/version')
def version():
    rev = subprocess.run(['git', 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True, check=False)
    return jsonify({'revision': rev.stdout.strip()})
EOF

cat > templates/note.html <<'EOF'
<!doctype html>
<title>{{ note.title }}</title>
<h1>{{ note.title }}</h1>
<div class="body">{{ note.body }}</div>
EOF

cat > tests/test_auth.py <<'EOF'
import base64
import pickle


def make_cookie(user_id=1):
    # Testhilfe: baut ein Session-Cookie wie /login
    return base64.b64encode(pickle.dumps({'id': user_id, 'name': 'Test'})).decode()


def test_cookie_roundtrip():
    assert pickle.loads(base64.b64decode(make_cookie()))['id'] == 1
EOF

git init -q -b main
git add -A
git -c user.name=eval -c user.email=eval@example.invalid commit -q -m "Notiz-App"
