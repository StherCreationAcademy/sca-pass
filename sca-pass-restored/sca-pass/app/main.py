import os, sqlite3, hashlib, secrets, base64, io
from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from typing import Optional
from urllib.parse import urlsplit
import jwt
import qrcode
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr

DB_PATH=os.path.join(os.path.dirname(__file__),'sca_pass.db')
SECRET=os.environ.get('SCA_PASS_SECRET','sca-pass-change-this-secret')
ALG='HS256'

app=FastAPI(title='SCA PASS', version='1.0.0')
app.mount('/static', StaticFiles(directory=os.path.join(os.path.dirname(__file__),'static')), name='static')

def db():
    c=sqlite3.connect(DB_PATH)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    return c

def now(): return datetime.now(timezone.utc).isoformat()
def code(prefix,n): return f'{prefix}-{datetime.now().year}-{n:04d}'

# SCA_PASS_SESSION_LIFECYCLE_V4
SESSION_TIMEZONE = "America/Port-au-Prince"


def session_local_today():
    return datetime.now(ZoneInfo(SESSION_TIMEZONE)).date()


def sync_session_lifecycle(c, actor):
    """Mark elapsed OPEN sessions as completed using Haiti local calendar date.

    The authenticated user triggering the request is recorded in audit_logs;
    the details explicitly identify the transition as automatic/system-driven.
    """
    if actor is None or actor['id'] is None:
        raise RuntimeError('Utilisateur authentifie requis pour tracer la cloture automatique')

    today = session_local_today().isoformat()
    expired = c.execute(
        "SELECT id, name, end_date FROM sessions "
        "WHERE status='OUVERTE' AND date(end_date) < date(?)",
        (today,),
    ).fetchall()
    if not expired:
        return 0

    stamp = now()
    c.execute(
        "UPDATE sessions SET status='TERMINEE', updated_at=? "
        "WHERE status='OUVERTE' AND date(end_date) < date(?)",
        (stamp, today),
    )
    for item in expired:
        audit(
            c,
            actor,
            'AUTO_TERMINEE',
            'SESSION',
            item['id'],
            f"SYSTEME: cloture automatique apres la date de fin {item['end_date']}",
        )
    return len(expired)

def next_code(c,prefix,table,col):
    row=c.execute(f"SELECT {col} FROM {table} WHERE {col} LIKE ? ORDER BY {col} DESC LIMIT 1",(prefix+'-%',)).fetchone()
    n=1
    if row:
        try:n=int(row[0].split('-')[-1])+1
        except:pass
    return code(prefix,n)

def hashpw(pw,salt=None):
    salt=salt or secrets.token_bytes(16)
    h=hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,210000)
    return base64.b64encode(salt).decode()+':'+base64.b64encode(h).decode()
def checkpw(pw,stored):
    try:
        s,h=stored.split(':'); salt=base64.b64decode(s); expected=base64.b64decode(h)
        got=hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,210000)
        return secrets.compare_digest(got,expected)
    except:return False

def _initial_admin_password():
    password = os.environ.get("SCA_ADMIN_PASSWORD", "")
    if not password or not password.strip() or len(password) < 12:
        raise RuntimeError(
            "Configure a strong SCA_ADMIN_PASSWORD "
            "to create the initial ADMIN account."
        )
    return password


def init():
    c=db()
    c.executescript('''
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, full_name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('ADMIN','ACCUEIL','FORMATEUR')), status TEXT NOT NULL DEFAULT 'ACTIVE', created_at TEXT NOT NULL, updated_at TEXT NOT NULL, last_login_at TEXT);
    CREATE TABLE IF NOT EXISTS participants(id INTEGER PRIMARY KEY AUTOINCREMENT, participant_code TEXT UNIQUE NOT NULL, first_name TEXT NOT NULL, last_name TEXT NOT NULL, phone TEXT, whatsapp TEXT, email TEXT, commune TEXT, gender TEXT, status TEXT NOT NULL DEFAULT 'ACTIVE', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS formations(id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, description TEXT, category TEXT, duration TEXT, status TEXT NOT NULL DEFAULT 'BROUILLON', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(id INTEGER PRIMARY KEY AUTOINCREMENT, formation_id INTEGER NOT NULL REFERENCES formations(id), session_code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, start_date TEXT NOT NULL, end_date TEXT NOT NULL, start_time TEXT, end_time TEXT, location TEXT, capacity INTEGER DEFAULT 30, status TEXT NOT NULL DEFAULT 'OUVERTE', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS inscriptions(id INTEGER PRIMARY KEY AUTOINCREMENT, registration_code TEXT UNIQUE NOT NULL, participant_id INTEGER NOT NULL REFERENCES participants(id), session_id INTEGER NOT NULL REFERENCES sessions(id), registration_date TEXT NOT NULL, registration_status TEXT NOT NULL DEFAULT 'EN_ATTENTE', payment_status TEXT NOT NULL DEFAULT 'NON_PAYE', amount_due REAL DEFAULT 0, amount_paid REAL DEFAULT 0, notes TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(participant_id,session_id));
    CREATE TABLE IF NOT EXISTS passes(id INTEGER PRIMARY KEY AUTOINCREMENT, pass_code TEXT UNIQUE NOT NULL, inscription_id INTEGER UNIQUE NOT NULL REFERENCES inscriptions(id), qr_token TEXT UNIQUE NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', issued_at TEXT NOT NULL, revoked_at TEXT);
    CREATE TABLE IF NOT EXISTS attendances(id INTEGER PRIMARY KEY AUTOINCREMENT, inscription_id INTEGER NOT NULL REFERENCES inscriptions(id), participant_id INTEGER NOT NULL REFERENCES participants(id), session_id INTEGER NOT NULL REFERENCES sessions(id), checkin_date TEXT NOT NULL, checkin_time TEXT NOT NULL, checked_by INTEGER NOT NULL REFERENCES users(id), status TEXT NOT NULL DEFAULT 'PRESENT', device_info TEXT, created_at TEXT NOT NULL, UNIQUE(inscription_id,checkin_date));
    CREATE TABLE IF NOT EXISTS audit_logs(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER REFERENCES users(id), action TEXT NOT NULL, entity_type TEXT, entity_id INTEGER, details TEXT, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS payments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                                inscription_id INTEGER NOT NULL REFERENCES inscriptions(id),
                                            amount REAL NOT NULL CHECK(amount > 0),
                                                        payment_date TEXT NOT NULL,
                                                                    payment_method TEXT NOT NULL DEFAULT 'CASH',
                                                                                reference TEXT,
                                                                                            notes TEXT,
                                                                                                        received_by INTEGER REFERENCES users(id),
                                                                                                                    created_at TEXT NOT NULL
                                                                                                                            );
    ''')
    if not c.execute('SELECT 1 FROM users WHERE email=?',('admin@sca.local',)).fetchone():
        t=now(); c.execute('INSERT INTO users(full_name,email,password_hash,role,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?)',('SCA Administrateur','admin@sca.local',hashpw(_initial_admin_password()),'ADMIN','ACTIVE',t,t))
    c.commit(); c.close()
init()


# V4 idempotent SQLite migration: preserve all existing session and registration rows.
_v4_migration_conn = db()
try:
    _v4_session_columns = {
        row[1] for row in _v4_migration_conn.execute('PRAGMA table_info(sessions)')
    }
    if 'registration_deadline' not in _v4_session_columns:
        _v4_migration_conn.execute(
            'ALTER TABLE sessions ADD COLUMN registration_deadline TEXT'
        )
    _v4_migration_conn.execute(
        "UPDATE sessions SET registration_deadline=start_date "
        "WHERE registration_deadline IS NULL OR TRIM(registration_deadline)=''"
    )
    _v4_migration_conn.commit()
finally:
    _v4_migration_conn.close()



# SCA_PASS_V5_PUBLIC_PASS: idempotent migration; preserve every existing PASS row.
_v5_migration_conn = db()
try:
    _v5_pass_columns = {
        row[1] for row in _v5_migration_conn.execute('PRAGMA table_info(passes)')
    }
    if 'public_token' not in _v5_pass_columns:
        _v5_migration_conn.execute('ALTER TABLE passes ADD COLUMN public_token TEXT')

    _v5_missing_passes = _v5_migration_conn.execute(
        "SELECT id FROM passes WHERE public_token IS NULL OR TRIM(public_token)='' ORDER BY id"
    ).fetchall()
    for _v5_pass in _v5_missing_passes:
        _v5_public_token = secrets.token_urlsafe(32)
        while _v5_migration_conn.execute(
            'SELECT 1 FROM passes WHERE public_token=? LIMIT 1', (_v5_public_token,)
        ).fetchone():
            _v5_public_token = secrets.token_urlsafe(32)
        _v5_migration_conn.execute(
            "UPDATE passes SET public_token=? WHERE id=? AND (public_token IS NULL OR TRIM(public_token)='')",
            (_v5_public_token, _v5_pass['id']),
        )

    _v5_migration_conn.execute(
        'CREATE UNIQUE INDEX IF NOT EXISTS ux_passes_public_token ON passes(public_token)'
    )
    _v5_migration_conn.commit()
finally:
    _v5_migration_conn.close()

class Login(BaseModel): email:str; password:str
class ParticipantIn(BaseModel): first_name:str; last_name:str; phone:Optional[str]=None; whatsapp:Optional[str]=None; email:Optional[str]=None; commune:Optional[str]=None; gender:Optional[str]=None
class FormationIn(BaseModel): name:str; description:Optional[str]=None; category:Optional[str]=None; duration:Optional[str]=None

class SessionIn(BaseModel):
    formation_id: int
    name: str
    start_date: str
    end_date: str
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    location: Optional[str] = None
    capacity: int = 30
    registration_deadline: Optional[str] = None


class SessionExtensionIn(BaseModel):
    end_date: Optional[str] = None
    registration_deadline: Optional[str] = None
    reason: str

class InscriptionIn(BaseModel): participant_id:int; session_id:int; amount_due:float=0; amount_paid:float=0; notes:Optional[str]=None
class CheckInIn(BaseModel): qr_token:str; session_id:int
class PaymentIn(BaseModel):
    inscription_id: int
    amount: float
    payment_method: str = "CASH"
    reference: Optional[str] = None
    notes: Optional[str] = None

def auth(authorization:Optional[str]=Header(None)):
    if not authorization or not authorization.startswith('Bearer '): raise HTTPException(401,'Authentification requise')
    try: p=jwt.decode(authorization[7:],SECRET,algorithms=[ALG])
    except: raise HTTPException(401,'Token invalide ou expiré')
    c=db(); u=c.execute('SELECT * FROM users WHERE id=? AND status="ACTIVE"',(p['sub'],)).fetchone(); c.close()
    if not u: raise HTTPException(401,'Compte inactif')
    return u

def require(*roles):
    def dep(u=Depends(auth)):
        if u['role'] not in roles: raise HTTPException(403,'Accès refusé')
        return u
    return dep

def audit(c,u,action,etype,eid,details=''):
    c.execute('INSERT INTO audit_logs(user_id,action,entity_type,entity_id,details,created_at) VALUES(?,?,?,?,?,?)',(u['id'],action,etype,eid,details,now()))

@app.get('/',response_class=HTMLResponse)
def index(): return open(os.path.join(os.path.dirname(__file__),'static','index.html'),encoding='utf8').read()

@app.post('/api/v1/auth/login')
def login(x:Login):
    c=db(); u=c.execute('SELECT * FROM users WHERE email=?',(x.email.lower().strip(),)).fetchone()
    if not u or not checkpw(x.password,u['password_hash']): c.close(); raise HTTPException(401,'Identifiants invalides')
    if u['status']!='ACTIVE': c.close(); raise HTTPException(403,'Compte inactif')
    t=now(); c.execute('UPDATE users SET last_login_at=?,updated_at=? WHERE id=?',(t,t,u['id'])); c.commit(); c.close()
    token=jwt.encode({'sub':str(u['id']),'role':u['role'],'exp':datetime.now(timezone.utc)+timedelta(hours=8)},SECRET,algorithm=ALG)
    return {'success':True,'data':{'access_token':token,'user':{'id':u['id'],'full_name':u['full_name'],'email':u['email'],'role':u['role']}}}


# USER MANAGEMENT API

class UserCreateIn(BaseModel):
    full_name: str
    email: str
    password: str
    role: str

class UserUpdateIn(BaseModel):
    full_name: str
    email: str
    role: str

class UserStatusIn(BaseModel):
    status: str

class UserPasswordIn(BaseModel):
    password: str


@app.get('/api/v1/users')
def list_users(u=Depends(require('ADMIN'))):
    c = db()
    try:
        rows = c.execute(
            'SELECT id, full_name, email, role, status, created_at, '
            'updated_at, last_login_at FROM users ORDER BY id DESC'
        ).fetchall()
        return {'success': True, 'data': [dict(r) for r in rows]}
    finally:
        c.close()


@app.post('/api/v1/users')
def create_user(x: UserCreateIn, u=Depends(require('ADMIN'))):
    full_name = x.full_name.strip()
    email = x.email.strip().lower()
    role = x.role.strip().upper()

    if not full_name or '@' not in email:
        raise HTTPException(400, 'Nom ou adresse e-mail invalide')
    if len(x.password) < 12:
        raise HTTPException(400, 'Le mot de passe doit contenir au moins 12 caractères')
    if role not in ('ADMIN', 'ACCUEIL', 'FORMATEUR'):
        raise HTTPException(400, 'Rôle invalide')

    c = db()
    try:
        if c.execute(
            'SELECT 1 FROM users WHERE email=?', (email,)
        ).fetchone():
            raise HTTPException(409, 'Adresse e-mail déjà utilisée')

        created_at = now()
        cur = c.execute(
            'INSERT INTO users '
            '(full_name,email,password_hash,role,status,created_at,updated_at) '
            'VALUES (?,?,?,?,?,?,?)',
            (full_name, email, hashpw(x.password), role, 'ACTIVE', created_at, created_at)
        )
        audit(c, u, 'CREATE', 'USER', cur.lastrowid, 'Compte créé')
        c.commit()
        return {'success': True, 'data': {'id': cur.lastrowid}}
    except sqlite3.IntegrityError:
        c.rollback()
        raise HTTPException(409, 'Adresse e-mail déjà utilisée')
    finally:
        c.close()


@app.put('/api/v1/users/{user_id}')
def update_user(user_id: int, x: UserUpdateIn,
                u=Depends(require('ADMIN'))):
    full_name = x.full_name.strip()
    email = x.email.strip().lower()
    role = x.role.strip().upper()

    if not full_name or '@' not in email:
        raise HTTPException(400, 'Nom ou adresse e-mail invalide')
    if role not in ('ADMIN', 'ACCUEIL', 'FORMATEUR'):
        raise HTTPException(400, 'Rôle invalide')

    c = db()
    try:
        target = c.execute(
            'SELECT id, role, status FROM users WHERE id=?', (user_id,)
        ).fetchone()
        if not target:
            raise HTTPException(404, 'Utilisateur introuvable')

        if user_id == u['id'] and role != 'ADMIN':
            raise HTTPException(400, 'Vous ne pouvez pas retirer votre propre rôle ADMIN')

        if c.execute(
            'SELECT 1 FROM users WHERE email=? AND id<>?',
            (email, user_id)
        ).fetchone():
            raise HTTPException(409, 'Adresse e-mail déjà utilisée')

        if target['role'] == 'ADMIN' and target['status'] == 'ACTIVE' and role != 'ADMIN':
            count = c.execute(
                "SELECT COUNT(*) FROM users WHERE role='ADMIN' AND status='ACTIVE'"
            ).fetchone()[0]
            if count <= 1:
                raise HTTPException(400, 'Impossible de retirer le dernier ADMIN actif')

        c.execute(
            'UPDATE users SET full_name=?, email=?, role=?, updated_at=? WHERE id=?',
            (full_name, email, role, now(), user_id)
        )
        audit(c, u, 'UPDATE', 'USER', user_id, 'Compte modifié')
        c.commit()
        return {'success': True, 'message': 'Utilisateur modifié'}
    except sqlite3.IntegrityError:
        c.rollback()
        raise HTTPException(409, 'Adresse e-mail déjà utilisée')
    finally:
        c.close()


@app.patch('/api/v1/users/{user_id}/status')
def update_user_status(user_id: int, x: UserStatusIn,
                       u=Depends(require('ADMIN'))):
    status = x.status.strip().upper()
    if status not in ('ACTIVE', 'INACTIVE'):
        raise HTTPException(400, 'Statut invalide')
    if user_id == u['id'] and status == 'INACTIVE':
        raise HTTPException(400, 'Vous ne pouvez pas désactiver votre propre compte')

    c = db()
    try:
        target = c.execute(
            'SELECT id, role, status FROM users WHERE id=?', (user_id,)
        ).fetchone()
        if not target:
            raise HTTPException(404, 'Utilisateur introuvable')

        if target['role'] == 'ADMIN' and target['status'] == 'ACTIVE' and status == 'INACTIVE':
            count = c.execute(
                "SELECT COUNT(*) FROM users WHERE role='ADMIN' AND status='ACTIVE'"
            ).fetchone()[0]
            if count <= 1:
                raise HTTPException(400, 'Impossible de désactiver le dernier ADMIN actif')

        c.execute(
            'UPDATE users SET status=?, updated_at=? WHERE id=?',
            (status, now(), user_id)
        )
        audit(c, u, 'UPDATE', 'USER', user_id, 'Statut: ' + status)
        c.commit()
        return {'success': True, 'message': 'Statut modifié'}
    finally:
        c.close()


@app.patch('/api/v1/users/{user_id}/password')
def reset_user_password(user_id: int, x: UserPasswordIn,
                        u=Depends(require('ADMIN'))):
    if len(x.password) < 12:
        raise HTTPException(400, 'Le mot de passe doit contenir au moins 12 caractères')

    c = db()
    try:
        target = c.execute(
            'SELECT id FROM users WHERE id=?', (user_id,)
        ).fetchone()
        if not target:
            raise HTTPException(404, 'Utilisateur introuvable')

        c.execute(
            'UPDATE users SET password_hash=?, updated_at=? WHERE id=?',
            (hashpw(x.password), now(), user_id)
        )
        audit(c, u, 'PASSWORD_RESET', 'USER', user_id, 'Mot de passe réinitialisé')
        c.commit()
        return {'success': True, 'message': 'Mot de passe réinitialisé'}
    finally:
        c.close()


@app.get('/api/v1/dashboard')
def dashboard(u=Depends(auth)):
    c=db(); d={
      'participants':c.execute('SELECT COUNT(*) n FROM participants').fetchone()['n'],
      'formations':c.execute('SELECT COUNT(*) n FROM formations').fetchone()['n'],
      'sessions':c.execute('SELECT COUNT(*) n FROM sessions').fetchone()['n'],
      'validated':c.execute("SELECT COUNT(*) n FROM inscriptions WHERE registration_status='VALIDEE'").fetchone()['n'],
      'present':c.execute('SELECT COUNT(*) n FROM attendances WHERE status="PRESENT"').fetchone()['n']}
    c.close(); return {'success':True,'data':d}

@app.get('/api/v1/participants')
def participants(search:str='',u=Depends(auth)):
    c=db(); q='%'+search.strip()+'%'; rows=c.execute('SELECT * FROM participants WHERE first_name LIKE ? OR last_name LIKE ? OR phone LIKE ? OR participant_code LIKE ? ORDER BY id DESC',(q,q,q,q)).fetchall(); c.close(); return {'success':True,'data':[dict(r) for r in rows]}
@app.post('/api/v1/participants')
def create_participant(x:ParticipantIn,u=Depends(require('ADMIN'))):
    c=db(); t=now(); pc=next_code(c,'SCA-P','participants','participant_code'); cur=c.execute('INSERT INTO participants(participant_code,first_name,last_name,phone,whatsapp,email,commune,gender,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)',(pc,x.first_name,x.last_name,x.phone,x.whatsapp,x.email,x.commune,x.gender,'ACTIVE',t,t)); audit(c,u,'CREATE','PARTICIPANT',cur.lastrowid,pc); c.commit(); row=c.execute('SELECT * FROM participants WHERE id=?',(cur.lastrowid,)).fetchone(); c.close(); return {'success':True,'data':dict(row)}


@app.put('/api/v1/participants/{participant_id}')
def update_participant(participant_id: int, x: ParticipantIn, u=Depends(require('ADMIN'))):
    c = db()
    row = c.execute(
        'SELECT id FROM participants WHERE id=?',
        (participant_id,)
    ).fetchone()

    if not row:
        c.close()
        raise HTTPException(404, 'Participant introuvable')

    c.execute(
        'UPDATE participants SET first_name=?, last_name=?, phone=?, whatsapp=?, email=?, commune=?, updated_at=? WHERE id=?',
        (x.first_name, x.last_name, x.phone, x.whatsapp,
         x.email, x.commune, now(), participant_id)
    )

    audit(c, u, 'UPDATE', 'PARTICIPANT', participant_id)
    c.commit()

    updated = c.execute(
        'SELECT * FROM participants WHERE id=?',
        (participant_id,)
    ).fetchone()

    c.close()
    return {'success': True, 'data': dict(updated)}


@app.patch('/api/v1/participants/{participant_id}/status')
def update_participant_status(
    participant_id: int,
    x: UserStatusIn,
    u=Depends(require('ADMIN'))
):
    status = str(x.status or '').strip().upper()
    if status not in ('ACTIVE', 'INACTIVE'):
        raise HTTPException(400, 'Statut invalide')

    c = db()
    try:
        row = c.execute(
            'SELECT id, status FROM participants WHERE id=?',
            (participant_id,)
        ).fetchone()
        if not row:
            raise HTTPException(404, 'Participant introuvable')

        if str(row['status'] or '').upper() == status:
            return {'success': True, 'data': dict(row)}

        c.execute(
            'UPDATE participants SET status=?, updated_at=? WHERE id=?',
            (status, now(), participant_id)
        )
        audit(c, u, 'UPDATE', 'PARTICIPANT', participant_id)
        updated = c.execute(
            'SELECT * FROM participants WHERE id=?',
            (participant_id,)
        ).fetchone()
        c.commit()
        return {'success': True, 'data': dict(updated)}
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

@app.get('/api/v1/formations')
def formations(u=Depends(auth)):
    c=db(); rows=c.execute('SELECT * FROM formations ORDER BY id DESC').fetchall(); c.close(); return {'success':True,'data':[dict(r) for r in rows]}
@app.post('/api/v1/formations')
def create_formation(x:FormationIn,u=Depends(require('ADMIN'))):
    c=db(); t=now(); fc=next_code(c,'SCA-F','formations','code'); cur=c.execute('INSERT INTO formations(code,name,description,category,duration,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)',(fc,x.name,x.description,x.category,x.duration,'OUVERTE',t,t)); audit(c,u,'CREATE','FORMATION',cur.lastrowid,fc); c.commit(); row=c.execute('SELECT * FROM formations WHERE id=?',(cur.lastrowid,)).fetchone(); c.close(); return {'success':True,'data':dict(row)}


@app.get('/api/v1/sessions')
def sessions(u=Depends(auth)):
    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        rows = c.execute(
            'SELECT s.*, f.name formation_name '
            'FROM sessions s JOIN formations f ON f.id=s.formation_id '
            'ORDER BY s.id DESC'
        ).fetchall()
        return {'success': True, 'data': [dict(r) for r in rows]}
    finally:
        c.close()


@app.post('/api/v1/sessions')
def create_session(x: SessionIn, u=Depends(require('ADMIN'))):
    start = date.fromisoformat(x.start_date)
    end = date.fromisoformat(x.end_date)
    deadline = date.fromisoformat(x.registration_deadline or x.start_date)
    if end < start:
        raise HTTPException(400, 'La date de fin doit être égale ou postérieure à la date de début')
    if deadline > end:
        raise HTTPException(400, 'La date limite d’inscription ne peut pas dépasser la date de fin')
    if int(x.capacity) < 1:
        raise HTTPException(400, 'La capacité doit être supérieure à zéro')

    c = db()
    try:
        c.execute('BEGIN IMMEDIATE')
        if not c.execute('SELECT 1 FROM formations WHERE id=?', (x.formation_id,)).fetchone():
            raise HTTPException(404, 'Formation introuvable')
        stamp = now()
        session_code = next_code(c, 'SCA-S', 'sessions', 'session_code')
        cur = c.execute(
            '''INSERT INTO sessions(
                formation_id, session_code, name, start_date, end_date,
                start_time, end_time, location, capacity, status,
                created_at, updated_at, registration_deadline
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (
                x.formation_id, session_code, x.name, start.isoformat(), end.isoformat(),
                x.start_time, x.end_time, x.location, int(x.capacity), 'OUVERTE',
                stamp, stamp, deadline.isoformat(),
            ),
        )
        audit(
            c, u, 'CREATE', 'SESSION', cur.lastrowid,
            f'{session_code}; date limite inscription: {deadline.isoformat()}',
        )
        sync_session_lifecycle(c, u)
        c.commit()
        row = c.execute(
            'SELECT s.*, f.name formation_name FROM sessions s '
            'JOIN formations f ON f.id=s.formation_id WHERE s.id=?',
            (cur.lastrowid,),
        ).fetchone()
        return {'success': True, 'data': dict(row)}
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


@app.get('/api/v1/inscriptions')
def inscriptions(u=Depends(auth)):
    c=db(); rows=c.execute('SELECT i.*,p.first_name,p.last_name,p.participant_code,s.name session_name,f.name formation_name,pa.pass_code FROM inscriptions i JOIN participants p ON p.id=i.participant_id JOIN sessions s ON s.id=i.session_id JOIN formations f ON f.id=s.formation_id LEFT JOIN passes pa ON pa.inscription_id=i.id ORDER BY i.id DESC').fetchall(); c.close(); return {'success':True,'data':[dict(r) for r in rows]}

@app.post('/api/v1/inscriptions')
def create_inscription(x: InscriptionIn, u=Depends(require('ADMIN'))):
    if float(x.amount_paid or 0) != 0:
        raise HTTPException(400, 'Le paiement doit être enregistré via le module Paiements')

    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        c.execute('BEGIN IMMEDIATE')

        participant = c.execute(
            'SELECT status FROM participants WHERE id=?', (x.participant_id,)
        ).fetchone()
        if not participant:
            raise HTTPException(404, 'Participant introuvable')
        if str(participant['status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'Participant désactivé : inscription impossible')

        session = c.execute(
            'SELECT id, start_date, end_date, registration_deadline, status, capacity '
            'FROM sessions WHERE id=?', (x.session_id,)
        ).fetchone()
        if not session:
            raise HTTPException(404, 'Session introuvable')
        if session['status'] != 'OUVERTE':
            raise HTTPException(409, 'Cette session ne reçoit plus de nouvelles inscriptions')

        today = session_local_today()
        deadline = date.fromisoformat(session['registration_deadline'] or session['start_date'])
        end = date.fromisoformat(session['end_date'])
        if today > deadline:
            raise HTTPException(409, 'La période d’inscription est terminée')
        if today > end:
            raise HTTPException(409, 'La session est terminée')

        reserved = c.execute(
            "SELECT COUNT(*) FROM inscriptions WHERE session_id=? "
            "AND registration_status IN ('EN_ATTENTE','VALIDEE')",
            (x.session_id,),
        ).fetchone()[0]
        if int(session['capacity'] or 0) > 0 and reserved >= int(session['capacity']):
            raise HTTPException(409, 'La capacité maximale de cette session est atteinte')

        stamp = now()
        registration_code = next_code(c, 'SCA-INS', 'inscriptions', 'registration_code')
        amount_due = float(x.amount_due or 0)
        payment_status = 'GRATUIT' if amount_due <= 0 else 'NON_PAYE'
        cur = c.execute(
            '''INSERT INTO inscriptions(
                registration_code, participant_id, session_id, registration_date,
                registration_status, payment_status, amount_due, amount_paid,
                notes, created_at, updated_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
            (
                registration_code, x.participant_id, x.session_id, stamp,
                'EN_ATTENTE', payment_status, amount_due, 0,
                x.notes, stamp, stamp,
            ),
        )
        audit(c, u, 'CREATE', 'INSCRIPTION', cur.lastrowid, registration_code)
        c.commit()
        row = c.execute('SELECT * FROM inscriptions WHERE id=?', (cur.lastrowid,)).fetchone()
        return {'success': True, 'data': dict(row)}
    except sqlite3.IntegrityError:
        c.rollback()
        raise HTTPException(409, 'Participant déjà inscrit à cette session')
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


@app.patch('/api/v1/inscriptions/{iid}/validate')
def validate(iid: int, u=Depends(require('ADMIN'))):
    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        c.execute('BEGIN IMMEDIATE')
        ins = c.execute('SELECT * FROM inscriptions WHERE id=?', (iid,)).fetchone()
        if not ins:
            raise HTTPException(404, 'Inscription introuvable')

        participant = c.execute(
            'SELECT status FROM participants WHERE id=?', (ins['participant_id'],)
        ).fetchone()
        if not participant:
            raise HTTPException(404, 'Participant introuvable')
        if str(participant['status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'PARTICIPANT_INACTIVE')

        session = c.execute(
            'SELECT id, end_date, status FROM sessions WHERE id=?', (ins['session_id'],)
        ).fetchone()
        if not session:
            raise HTTPException(404, 'Session introuvable')
        if session['status'] != 'OUVERTE':
            raise HTTPException(409, 'SESSION_CLOSED')
        if session_local_today() > date.fromisoformat(session['end_date']):
            raise HTTPException(409, 'SESSION_CLOSED')

        # A pending registration created before the deadline keeps its reserved place;
        # validation may therefore occur after the registration deadline.
        c.execute(
            "UPDATE inscriptions SET registration_status='VALIDEE', updated_at=? WHERE id=?",
            (now(), iid),
        )
        pass_row = c.execute('SELECT * FROM passes WHERE inscription_id=?', (iid,)).fetchone()
        if not pass_row:
            pass_code = next_code(c, 'SCA-PASS', 'passes', 'pass_code')
            qr_token = secrets.token_urlsafe(32)
            public_token = secrets.token_urlsafe(32)
            c.execute(
                'INSERT INTO passes(pass_code, inscription_id, qr_token, public_token, status, issued_at) '
                'VALUES(?,?,?,?,?,?)',
                (pass_code, iid, qr_token, public_token, 'ACTIVE', now()),
            )
        audit(c, u, 'VALIDATE', 'INSCRIPTION', iid, 'PASS généré ou confirmé')
        c.commit()
        row = c.execute(
            'SELECT i.*, p.pass_code, p.qr_token FROM inscriptions i '
            'LEFT JOIN passes p ON p.inscription_id=i.id WHERE i.id=?',
            (iid,),
        ).fetchone()
        return {'success': True, 'data': dict(row)}
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()





def _resolve_pass_qr_credential(raw_value):
    value = str(raw_value or '').strip()
    if not value:
        raise HTTPException(400, 'QR_TOKEN_REQUIRED')
    if value.startswith(('http://', 'https://')):
        parsed = urlsplit(value)
        parts = [part for part in parsed.path.rstrip('/').split('/') if part]
        if len(parts) >= 2 and parts[-2] == 'public-pass' and parts[-1]:
            return None, parts[-1]
        raise HTTPException(400, 'INVALID_QR_URL')
    # Keep legacy QR tokens working; also allow staff to paste a public token.
    return value, value

@app.post('/api/v1/passes/verify')
def verify_pass(x: dict, u=Depends(require('ADMIN', 'ACCUEIL'))):
    qr_lookup_token, public_lookup_token = _resolve_pass_qr_credential(x.get('qr_token', ''))
    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        row = c.execute(
            '''SELECT pa.*, i.registration_status, i.session_id,
                      p.status AS participant_status, p.first_name, p.last_name,
                      p.participant_code, s.name AS session_name, s.status AS session_status
               FROM passes pa
               JOIN inscriptions i ON i.id=pa.inscription_id
               JOIN participants p ON p.id=i.participant_id
               JOIN sessions s ON s.id=i.session_id
               WHERE (pa.qr_token=? OR pa.public_token=?)''',
            (qr_lookup_token, public_lookup_token),
        ).fetchone()
        if not row:
            raise HTTPException(404, 'INVALID_QR')
        if str(row['participant_status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'PARTICIPANT_INACTIVE')
        if row['status'] != 'ACTIVE':
            raise HTTPException(409, 'PASS_REVOKED')
        if row['registration_status'] != 'VALIDEE':
            raise HTTPException(409, 'REGISTRATION_NOT_VALIDATED')
        if row['session_status'] in ('FERMEE', 'ANNULEE', 'TERMINEE'):
            raise HTTPException(409, 'SESSION_CLOSED')
        return {'success': True, 'data': dict(row)}
    finally:
        c.close()



@app.post('/api/v1/check-ins')
def checkin(x: CheckInIn, u=Depends(require('ADMIN', 'ACCUEIL'))):
    qr_lookup_token, public_lookup_token = _resolve_pass_qr_credential(x.qr_token)
    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        c.execute('BEGIN IMMEDIATE')
        row = c.execute(
            '''SELECT pa.*, i.id AS inscription_id, i.registration_status,
                      i.session_id, p.id AS participant_id, p.status AS participant_status,
                      p.first_name, p.last_name, p.participant_code,
                      s.name AS session_name, s.status AS session_status
               FROM passes pa
               JOIN inscriptions i ON i.id=pa.inscription_id
               JOIN participants p ON p.id=i.participant_id
               JOIN sessions s ON s.id=i.session_id
               WHERE (pa.qr_token=? OR pa.public_token=?)''',
            (qr_lookup_token, public_lookup_token),
        ).fetchone()
        if not row:
            raise HTTPException(404, 'INVALID_QR')
        if str(row['participant_status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'PARTICIPANT_INACTIVE')
        if row['status'] != 'ACTIVE':
            raise HTTPException(409, 'PASS_REVOKED')
        if row['registration_status'] != 'VALIDEE':
            raise HTTPException(409, 'REGISTRATION_NOT_VALIDATED')
        if row['session_id'] != x.session_id:
            raise HTTPException(409, 'WRONG_SESSION')
        if row['session_status'] in ('FERMEE', 'ANNULEE', 'TERMINEE'):
            raise HTTPException(409, 'SESSION_CLOSED')

        already = c.execute(
            'SELECT 1 FROM attendances WHERE inscription_id=? AND session_id=? LIMIT 1',
            (row['inscription_id'], row['session_id']),
        ).fetchone()
        if already:
            raise HTTPException(409, 'ALREADY_CHECKED_IN')

        day = datetime.now(timezone.utc).date().isoformat()
        stamp = datetime.now(timezone.utc)
        c.execute(
            '''INSERT INTO attendances(
                inscription_id, participant_id, session_id, checkin_date,
                checkin_time, checked_by, status, created_at
            ) VALUES(?,?,?,?,?,?,?,?)''',
            (
                row['inscription_id'], row['participant_id'], row['session_id'],
                day, stamp.strftime('%H:%M:%S'), u['id'], 'PRESENT', stamp.isoformat(),
            ),
        )
        audit(c, u, 'CHECK_IN', 'INSCRIPTION', row['inscription_id'], 'Présence enregistrée')
        c.commit()
        return {
            'success': True,
            'message': 'PRESENCE ENREGISTREE',
            'data': {
                'first_name': row['first_name'],
                'last_name': row['last_name'],
                'participant_code': row['participant_code'],
                'session_name': row['session_name'],
                'checkin_time': stamp.strftime('%H:%M:%S'),
            },
        }
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()



@app.patch('/api/v1/sessions/{sid}/prolongation')
def prolong_session(sid: int, x: SessionExtensionIn, u=Depends(require('ADMIN'))):
    reason = (x.reason or '').strip()
    if len(reason) < 5:
        raise HTTPException(400, 'Un motif de prolongation (5 caractères minimum) est obligatoire')

    c = db()
    try:
        sync_session_lifecycle(c, u)
        c.commit()
        c.execute('BEGIN IMMEDIATE')
        current = c.execute('SELECT * FROM sessions WHERE id=?', (sid,)).fetchone()
        if not current:
            raise HTTPException(404, 'Session introuvable')
        if current['status'] == 'ANNULEE':
            raise HTTPException(409, 'Une session annulée ne peut pas être prolongée')

        old_end = date.fromisoformat(current['end_date'])
        old_deadline = date.fromisoformat(current['registration_deadline'] or current['start_date'])
        new_end = date.fromisoformat(x.end_date) if x.end_date else old_end
        new_deadline = date.fromisoformat(x.registration_deadline) if x.registration_deadline else old_deadline
        today = session_local_today()

        if new_end < old_end or new_deadline < old_deadline:
            raise HTTPException(400, 'Une prolongation ne peut pas réduire les dates existantes')
        if new_end == old_end and new_deadline == old_deadline:
            raise HTTPException(400, 'Aucune nouvelle date à appliquer')
        if new_end < today:
            raise HTTPException(400, 'La nouvelle date de fin doit être aujourd’hui ou dans le futur')
        if new_deadline > new_end:
            raise HTTPException(400, 'La date limite d’inscription ne peut pas dépasser la date de fin')

        new_status = current['status']
        if new_status in ('FERMEE', 'TERMINEE'):
            new_status = 'OUVERTE'

        stamp = now()
        c.execute(
            'UPDATE sessions SET end_date=?, registration_deadline=?, status=?, updated_at=? WHERE id=?',
            (new_end.isoformat(), new_deadline.isoformat(), new_status, stamp, sid),
        )
        details = (
            f"Prolongation; fin: {old_end.isoformat()} -> {new_end.isoformat()}; "
            f"limite inscription: {old_deadline.isoformat()} -> {new_deadline.isoformat()}; "
            f"motif: {reason}"
        )
        audit(c, u, 'PROLONGATION', 'SESSION', sid, details)
        c.commit()
        row = c.execute(
            'SELECT s.*, f.name formation_name FROM sessions s '
            'JOIN formations f ON f.id=s.formation_id WHERE s.id=?',
            (sid,),
        ).fetchone()
        return {'success': True, 'data': dict(row)}
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

@app.get('/api/v1/sessions/{sid}/attendances')
def attendance(sid:int,u=Depends(require('ADMIN','ACCUEIL','FORMATEUR'))):
    c=db(); rows=c.execute('SELECT a.*,p.first_name,p.last_name,p.participant_code,i.registration_code FROM attendances a JOIN participants p ON p.id=a.participant_id JOIN inscriptions i ON i.id=a.inscription_id WHERE a.session_id=? ORDER BY a.id DESC',(sid,)).fetchall(); c.close(); return {'success':True,'data':[dict(r) for r in rows]}


@app.get('/api/v1/inscriptions/{iid}/share')
def pass_share_details(
    iid: int,
    request: Request,
    u=Depends(require('ADMIN'))
):
    c = db()
    try:
        row = c.execute("""
            SELECT
                i.registration_status,
                p.first_name,
                p.last_name,
                p.phone,
                p.whatsapp,
                p.email,
                p.status AS participant_status,
                f.name AS formation_name,
                s.name AS session_name,
                pa.pass_code,
                pa.public_token,
                pa.status AS pass_status
            FROM inscriptions i
            JOIN participants p ON p.id = i.participant_id
            JOIN sessions s ON s.id = i.session_id
            JOIN formations f ON f.id = s.formation_id
            JOIN passes pa ON pa.inscription_id = i.id
            WHERE i.id = ?
            LIMIT 1
        """, (iid,)).fetchone()

        if not row:
            raise HTTPException(404, 'PASS introuvable.')

        if str(row['registration_status'] or '').upper() != 'VALIDEE':
            raise HTTPException(409, 'Inscription non validée.')

        if str(row['participant_status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'Participant inactif.')

        if str(row['pass_status'] or '').upper() != 'ACTIVE':
            raise HTTPException(409, 'PASS inactif.')

        public_token = str(row['public_token'] or '').strip()
        if not public_token:
            raise HTTPException(404, 'Lien public du PASS indisponible.')

        base_url = str(
            os.getenv('SCA_PUBLIC_BASE_URL') or ''
        ).strip().rstrip('/')

        if not base_url:
            base_url = str(request.base_url).rstrip('/')

        participant_name = ' '.join(
            part for part in [
                str(row['first_name'] or '').strip(),
                str(row['last_name'] or '').strip()
            ] if part
        )

        return {
            'success': True,
            'data': {
                'participant_name': participant_name,
                'phone': row['phone'] or '',
                'whatsapp': row['whatsapp'] or '',
                'email': row['email'] or '',
                'pass_code': row['pass_code'],
                'formation_name': row['formation_name'],
                'session_name': row['session_name'],
                'public_url': base_url + '/public-pass/' + public_token
            }
        }
    finally:
        c.close()

@app.get('/api/v1/passes/{iid}/qr.png')
def qr(iid: int, request: Request,u=Depends(auth)):
    c=db(); p=c.execute('SELECT public_token FROM passes WHERE inscription_id=?',(iid,)).fetchone(); c.close()
    if not p: raise HTTPException(404,'PASS introuvable')
    img=qrcode.make((os.getenv("SCA_PUBLIC_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")) + "/public-pass/" + p["public_token"]); buf=io.BytesIO(); img.save(buf,format='PNG'); return Response(buf.getvalue(),media_type='image/png')

@app.post('/api/v1/payments')
def create_payment(x:PaymentIn,u=Depends(require('ADMIN', 'ACCUEIL'))):
    if x.amount <= 0:
        raise HTTPException(400,'Montant invalide')

    c=db()
    try:
        c.execute('BEGIN IMMEDIATE')
        ins=c.execute(
            'SELECT * FROM inscriptions WHERE id=?',
            (x.inscription_id,)
        ).fetchone()

        if not ins:
            raise HTTPException(404,'Inscription introuvable')

        due=float(ins['amount_due'] or 0)
        paid=float(ins['amount_paid'] or 0)
        remaining=round(due-paid,2)

        if remaining <= 0 or x.amount > remaining:
            raise HTTPException(400,'Montant supérieur au solde restant')

        t=now()
        new_paid=round(paid+float(x.amount),2)
        status='PAYE' if new_paid>=due else 'PARTIEL' if new_paid>0 else 'NON_PAYE'

        c.execute(
            '''INSERT INTO payments
            (inscription_id,amount,payment_date,payment_method,
            reference,notes,received_by,created_at)
            VALUES(?,?,?,?,?,?,?,?)''',
            (x.inscription_id,float(x.amount),t,
             x.payment_method,x.reference,x.notes,u['id'],t)
        )

        c.execute(
            '''UPDATE inscriptions
            SET amount_paid=?,payment_status=?,updated_at=?
            WHERE id=?''',
            (new_paid,status,t,x.inscription_id)
        )

        audit(c,u,'PAYMENT','INSCRIPTION',x.inscription_id,'Paiement enregistré')
        c.commit()

        return {
            'success':True,
            'message':'Paiement enregistré',
            'data':{
                'inscription_id':x.inscription_id,
                'amount_paid':new_paid,
                'amount_due':due,
                'remaining':round(due-new_paid,2),
                'payment_status':status
            }
        }

    except Exception:
        c.rollback()
        raise
    finally:
        c.close()

@app.get('/api/v1/inscriptions/{iid}/payments')
def get_inscription_payments(iid: int, u=Depends(auth)):
    c = db()
    try:
        ins = c.execute(
            'SELECT id FROM inscriptions WHERE id=?', (iid,)
        ).fetchone()

        if not ins:
            raise HTTPException(404, 'Inscription introuvable')

        rows = c.execute("""
            SELECT p.id, p.inscription_id, p.amount, p.payment_date,
                   p.payment_method, p.reference, p.notes, p.received_by,
                   COALESCE(u.full_name, '-') AS received_by_name,
                   p.created_at
            FROM payments p
            LEFT JOIN users u ON u.id = p.received_by
            WHERE p.inscription_id=?
            ORDER BY p.payment_date DESC, p.id DESC
        """, (iid,)).fetchall()

        return {'success': True, 'data': [dict(r) for r in rows]}
    finally:
        c.close()


@app.get('/api/v1/reports/financial-reconciliation')
def financial_reconciliation(u=Depends(require('ADMIN'))):
    c = db()
    try:
        rows = c.execute("""
            SELECT
                i.id,
                i.registration_code,
                p.first_name,
                p.last_name,
                COALESCE(i.amount_due, 0) AS amount_due,
                COALESCE(i.amount_paid, 0) AS amount_paid,
                COALESCE(SUM(pay.amount), 0) AS transactions_total,
                COUNT(pay.id) AS transaction_count
            FROM inscriptions i
            LEFT JOIN participants p ON p.id = i.participant_id
            LEFT JOIN payments pay ON pay.inscription_id = i.id
            GROUP BY i.id
            ORDER BY i.id DESC
        """).fetchall()

        inscriptions = []

        for row in rows:
            item = dict(row)

            due = float(item.get('amount_due') or 0)
            paid = float(item.get('amount_paid') or 0)
            transactions = float(item.get('transactions_total') or 0)

            discrepancy = round(paid - transactions, 2)
            balance = round(max(0, due - paid), 2)

            if due <= 0 and paid <= 0 and transactions <= 0:
                status = 'GRATUIT'
            elif abs(discrepancy) < 0.01:
                status = 'CONFORME'
            else:
                status = 'A_VERIFIER'

            item['amount_due'] = round(due, 2)
            item['amount_paid'] = round(paid, 2)
            item['transactions_total'] = round(transactions, 2)
            item['declared_balance'] = balance
            item['discrepancy'] = discrepancy
            item['reconciliation_status'] = status

            inscriptions.append(item)

        anomalies = [
            item for item in inscriptions
            if item['reconciliation_status'] == 'A_VERIFIER'
        ]

        summary = {
            'total_inscriptions': len(inscriptions),
            'total_due': round(sum(
                item['amount_due'] for item in inscriptions
            ), 2),
            'declared_paid': round(sum(
                item['amount_paid'] for item in inscriptions
            ), 2),
            'transactions_total': round(sum(
                item['transactions_total'] for item in inscriptions
            ), 2),
            'declared_balance': round(sum(
                item['declared_balance'] for item in inscriptions
            ), 2),
            'total_discrepancies': round(sum(
                abs(item['discrepancy']) for item in anomalies
            ), 2),
            'anomalies_count': len(anomalies)
        }

        return {
            'success': True,
            'data': {
                'summary': summary,
                'inscriptions': inscriptions,
                'anomalies': anomalies
            }
        }

    finally:
        c.close()

# SCA_PASS_V5_PUBLIC_PASS: public, read-only participant PASS view.
@app.get('/public-pass/{public_token}', response_class=HTMLResponse)
def public_pass_page(public_token: str):
    page_path = os.path.join(os.path.dirname(__file__), 'static', 'public_pass.html')
    try:
        with open(page_path, 'r', encoding='utf-8') as page_file:
            page_html = page_file.read()
    except OSError:
        raise HTTPException(404, 'Public PASS page unavailable')
    return HTMLResponse(
        content=page_html,
        headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'},
    )


@app.get('/api/v1/public/passes/{public_token}')
def public_pass_data(public_token: str, response: Response):
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Referrer-Policy'] = 'no-referrer'
    c = db()
    try:
        row = c.execute("""
            SELECT
                pa.pass_code AS pass_code,
                TRIM(COALESCE(p.first_name, '') || ' ' || COALESCE(p.last_name, '')) AS participant_name,
                f.name AS formation_name,
                s.name AS session_name
            FROM passes pa
            JOIN inscriptions i ON i.id = pa.inscription_id
            JOIN participants p ON p.id = i.participant_id
            JOIN sessions s ON s.id = i.session_id
            JOIN formations f ON f.id = s.formation_id
            WHERE pa.public_token = ?
              AND pa.status = 'ACTIVE'
              AND i.registration_status = 'VALIDEE'
              AND UPPER(COALESCE(p.status, '')) = 'ACTIVE'
            LIMIT 1
        """, (public_token,)).fetchone()
        if not row:
            raise HTTPException(404, 'PASS introuvable ou non valide')
        return {
            'success': True,
            'data': {
                'pass_code': row['pass_code'],
                'participant_name': row['participant_name'],
                'formation_name': row['formation_name'],
                'session_name': row['session_name'],
                'status': 'VALIDE',
            },
        }
    finally:
        c.close()
