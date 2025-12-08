import json
import sqlite3
import hashlib
import secrets
import os
from http.server import SimpleHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

DB_PATH = 'leads.db'

def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute('CREATE TABLE IF NOT EXISTS leads (id TEXT PRIMARY KEY, nome TEXT, telefone TEXT, email TEXT, tipo TEXT, status TEXT, createdAt TEXT)')
    try:
        conn.execute('ALTER TABLE leads ADD COLUMN comments TEXT')
    except Exception:
        pass
    conn.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT, salt TEXT, createdAt TEXT)')
    conn.execute('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT, createdAt TEXT)')
    conn.commit()
    conn.close()

def db_connect():
    return sqlite3.connect(DB_PATH)

class Handler(SimpleHTTPRequestHandler):
    def _cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.send_header('Access-Control-Allow-Credentials', 'true')

    def _parse_cookies(self):
        cookies = {}
        raw = self.headers.get('Cookie') or ''
        for part in raw.split(';'):
            if '=' in part:
                k, v = part.strip().split('=', 1)
                cookies[k] = v
        return cookies

    def _current_user(self):
        cookies = self._parse_cookies()
        token = cookies.get('auth')
        if not token:
            return None
        conn = db_connect()
        try:
            cur = conn.execute('SELECT username FROM sessions WHERE token=?', (token,))
            row = cur.fetchone()
            return row[0] if row else None
        finally:
            conn.close()

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == '/crm.html':
            # protect CRM page
            if not self._current_user():
                self.send_response(302)
                self._cors()
                self.send_header('Location', '/login.html')
                self.end_headers()
                return
            return super().do_GET()
        if parsed.path == '/api/leads':
            if not self._current_user():
                self.send_response(401)
                self._cors()
                self.end_headers()
                return
            conn = db_connect()
            try:
                cur = conn.execute('SELECT id,nome,telefone,email,tipo,status,createdAt,comments FROM leads ORDER BY createdAt DESC')
                rows = [
                    {
                        'id': r[0], 'nome': r[1], 'telefone': r[2], 'email': r[3],
                        'tipo': r[4], 'status': r[5], 'createdAt': r[6], 'comments': r[7] or ''
                    } for r in cur.fetchall()
                ]
            except Exception:
                cur = conn.execute('SELECT id,nome,telefone,email,tipo,status,createdAt FROM leads ORDER BY createdAt DESC')
                rows = [
                    {
                        'id': r[0], 'nome': r[1], 'telefone': r[2], 'email': r[3],
                        'tipo': r[4], 'status': r[5], 'createdAt': r[6]
                    } for r in cur.fetchall()
                ]
            conn.close()
            self.send_response(200)
            self._cors()
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(rows).encode('utf-8'))
            return
        return super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == '/api/login':
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length) if length else b''
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            username = (data.get('username') or '').strip()
            password = (data.get('password') or '').strip()
            if not username or not password:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            conn = db_connect()
            try:
                cur = conn.execute('SELECT password_hash,salt FROM users WHERE username=?', (username,))
                row = cur.fetchone()
                if not row:
                    self.send_response(401)
                    self._cors()
                    self.end_headers()
                    return
                ph, salt = row[0], row[1]
                test = hashlib.sha256((password + salt).encode('utf-8')).hexdigest()
                if test != ph:
                    self.send_response(401)
                    self._cors()
                    self.end_headers()
                    return
                token = secrets.token_hex(16)
                conn.execute('INSERT OR REPLACE INTO sessions(token,username,createdAt) VALUES (?,?,datetime("now"))', (token, username))
                conn.commit()
            finally:
                conn.close()
            self.send_response(200)
            self._cors()
            self.send_header('Set-Cookie', 'auth='+token+'; Path=/; HttpOnly; SameSite=Lax')
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'ok': True, 'user': username}).encode('utf-8'))
            return
        if parsed.path == '/api/logout':
            user = self._current_user()
            cookies = self._parse_cookies()
            token = cookies.get('auth')
            if token:
                conn = db_connect()
                try:
                    conn.execute('DELETE FROM sessions WHERE token=?', (token,))
                    conn.commit()
                finally:
                    conn.close()
            self.send_response(200)
            self._cors()
            self.send_header('Set-Cookie', 'auth=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax')
            self.end_headers()
            return
        if parsed.path == '/api/users':
            # add user (requires auth) or allow bootstrap if no users exist
            conn0 = db_connect()
            try:
                cur0 = conn0.execute('SELECT COUNT(*) FROM users')
                count = cur0.fetchone()[0]
            finally:
                conn0.close()
            if count > 0 and not self._current_user():
                self.send_response(401)
                self._cors()
                self.end_headers()
                return
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length) if length else b''
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            username = (data.get('username') or '').strip()
            password = (data.get('password') or '').strip()
            if not username or not password:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            salt = secrets.token_hex(8)
            ph = hashlib.sha256((password + salt).encode('utf-8')).hexdigest()
            conn = db_connect()
            try:
                conn.execute('INSERT OR REPLACE INTO users(username,password_hash,salt,createdAt) VALUES (?,?,?,datetime("now"))', (username, ph, salt))
                conn.commit()
            finally:
                conn.close()
            self.send_response(201)
            self._cors()
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({'ok': True, 'username': username}).encode('utf-8'))
            return
        if parsed.path == '/api/leads':
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length) if length else b''
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            # basic log
            try:
                print('[POST] /api/leads', data)
            except Exception:
                pass
            required = ['id','nome','telefone','email','tipo','status','createdAt']
            if not all(k in data and str(data[k]).strip() for k in required):
                self.send_response(422)
                self._cors()
                self.end_headers()
                return
            conn = db_connect()
            cols = ['id','nome','telefone','email','tipo','status','createdAt']
            vals = [data['id'], data['nome'], data['telefone'], data['email'], data['tipo'], data['status'], data['createdAt']]
            if 'comments' in data:
                cols.append('comments')
                vals.append(str(data.get('comments','')))
            sql = 'INSERT OR REPLACE INTO leads('+','.join(cols)+') VALUES ('+','.join(['?']*len(cols))+')'
            conn.execute(sql, tuple(vals))
            conn.commit()
            conn.close()
            self.send_response(201)
            self._cors()
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps(data).encode('utf-8'))
            return
        self.send_response(404)
        self._cors()
        self.end_headers()

    def do_PUT(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith('/api/leads/'):
            if not self._current_user():
                self.send_response(401)
                self._cors()
                self.end_headers()
                return
            lead_id = parsed.path.split('/')[-1]
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length) if length else b''
            try:
                data = json.loads(body.decode('utf-8'))
            except Exception:
                data = {}
            fields = []
            values = []
            for k in ['nome','telefone','email','tipo','status','createdAt','comments']:
                if k in data:
                    fields.append(f"{k}=?")
                    values.append(data[k])
            if not fields:
                self.send_response(400)
                self._cors()
                self.end_headers()
                return
            values.append(lead_id)
            conn = db_connect()
            conn.execute('UPDATE leads SET '+', '.join(fields)+' WHERE id=?', values)
            conn.commit()
            conn.close()
            self.send_response(200)
            self._cors()
            self.end_headers()
            return
        self.send_response(404)
        self._cors()
        self.end_headers()

    def do_DELETE(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith('/api/leads/'):
            if not self._current_user():
                self.send_response(401)
                self._cors()
                self.end_headers()
                return
            lead_id = parsed.path.split('/')[-1]
            conn = db_connect()
            conn.execute('DELETE FROM leads WHERE id=?', (lead_id,))
            conn.commit()
            conn.close()
            self.send_response(204)
            self._cors()
            self.end_headers()
            return
        self.send_response(404)
        self._cors()
        self.end_headers()

def run():
    init_db()
    port = int(os.environ.get('PORT', 8000))
    server = HTTPServer(('0.0.0.0', port), Handler)
    print(f"Servidor rodando na porta {port}")
    server.serve_forever()

if __name__ == '__main__':
    run()
