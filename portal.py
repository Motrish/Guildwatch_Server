"""Guildsync v0.3 portal. All read and write permissions are enforced server-side."""
import datetime as dt
import calendar
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import time
import os
from urllib.parse import urlsplit
from webauthn import generate_registration_options, generate_authentication_options, verify_registration_response, verify_authentication_response, options_to_json
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement, PublicKeyCredentialDescriptor
from security import SCHEMA as SECURITY_SCHEMA, audit, new_secret, consume, charge, quota
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from flask import Blueprint, abort, flash, g, jsonify, redirect, render_template, request, session, url_for, Response
from werkzeug.security import generate_password_hash, check_password_hash
from recipes import clean_crafters, refresh_catalog, search_recipes, PROFESSIONS
from wow_assets import initialize as initialize_assets, install_assets, refresh_items, FALLBACK
from guild_views import MODULES, clean_views
from characters import CLASSES, group_characters, role_labels, raid_role_groups, community_segments
from discord_support import SCHEMA as DISCORD_SCHEMA, snowflake

REGIONS=("EU","US","KR","TW","CN")
RULESETS=("PvE","PvP","RP-PvE","RP-PvP","Hardcore")
FACTIONS=("Alliance","Horde")

def realm_identity(region,ruleset,faction):
    if region in REGIONS and ruleset in RULESETS and faction in FACTIONS:
        return "Forever:"+region+":"+ruleset+":"+faction
    return None

def realm_parts(value):
    parts=value.split(":")
    if len(parts)==4 and parts[0]=="Forever" and realm_identity(*parts[1:])==value:
        return dict(region=parts[1],ruleset=parts[2],faction=parts[3])
    return dict(region="",ruleset="",faction="")

def realm_label(value):
    p=realm_parts(value)
    if not p["ruleset"]:return "Forever · noch nicht erkannt" if value=="Forever" else value
    return " · ".join((p["region"],p["ruleset"],"Allianz" if p["faction"]=="Alliance" else "Horde"))

def install(app, connect, valid):
    app.jinja_env.filters['realm_label']=realm_label
    app.jinja_env.filters['raid_role_groups']=raid_role_groups
    bp = Blueprint("portal", __name__)
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS portal_config (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE NOT NULL, password TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS guilds (id TEXT PRIMARY KEY, realm TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL COLLATE NOCASE, owner INTEGER REFERENCES users(id), approved INTEGER NOT NULL DEFAULT 0, visibility TEXT NOT NULL DEFAULT 'private', timezone TEXT NOT NULL DEFAULT 'Europe/Berlin', description INTEGER NOT NULL DEFAULT 1, names INTEGER NOT NULL DEFAULT 0, counts INTEGER NOT NULL DEFAULT 1, classes INTEGER NOT NULL DEFAULT 0, statuses INTEGER NOT NULL DEFAULT 0, levels INTEGER NOT NULL DEFAULT 0, history INTEGER NOT NULL DEFAULT 0, calendar INTEGER NOT NULL DEFAULT 0, UNIQUE(realm,name));
        CREATE TABLE IF NOT EXISTS guild_keys (id INTEGER PRIMARY KEY, guild_id TEXT NOT NULL REFERENCES guilds(id), digest TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL, used INTEGER, revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS members (guild_id TEXT NOT NULL, user_id INTEGER NOT NULL, key_id INTEGER NOT NULL, PRIMARY KEY(guild_id,user_id));
        CREATE TABLE IF NOT EXISTS hidden_events (guild_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY(guild_id,event_id));
        CREATE TABLE IF NOT EXISTS ginvite_rosters (guild_id TEXT PRIMARY KEY REFERENCES guilds(id), exported INTEGER NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS raid_role_visibility (guild_id TEXT PRIMARY KEY REFERENCES guilds(id), visible INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS guild_view_data (guild_id TEXT NOT NULL REFERENCES guilds(id), module TEXT NOT NULL, exported INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(guild_id,module));
        CREATE TABLE IF NOT EXISTS guild_view_visibility (guild_id TEXT NOT NULL REFERENCES guilds(id), module TEXT NOT NULL, visible INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(guild_id,module));
        CREATE TABLE IF NOT EXISTS ginvite_crafters (guild_id TEXT NOT NULL REFERENCES guilds(id), character_key TEXT NOT NULL, updated INTEGER NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(guild_id,character_key));
        CREATE TABLE IF NOT EXISTS recipe_visibility (guild_id TEXT PRIMARY KEY REFERENCES guilds(id), visible INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS recipe_catalog (spell INTEGER NOT NULL, item INTEGER NOT NULL, name TEXT NOT NULL, english TEXT NOT NULL, profession TEXT NOT NULL, PRIMARY KEY(spell,item));
        CREATE TABLE IF NOT EXISTS ginvite_visibility (guild_id TEXT PRIMARY KEY REFERENCES guilds(id), visible INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS personal_feeds (digest TEXT PRIMARY KEY, guild_id TEXT NOT NULL, user_id INTEGER NOT NULL, character TEXT NOT NULL, created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS attempts (bucket TEXT PRIMARY KEY, start INTEGER NOT NULL, count INTEGER NOT NULL);
        """)
        from armory import SCHEMA as ARMORY_SCHEMA
        db.executescript(ARMORY_SCHEMA)
        initialize_assets(db)
        db.executescript(DISCORD_SCHEMA)
        db.executescript(SECURITY_SCHEMA)
        db.executescript("""
        CREATE TABLE IF NOT EXISTS totp_enrollment (binding TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,secret TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS passkeys (credential_id TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,rp_id TEXT NOT NULL,public_key BLOB NOT NULL,sign_count INTEGER NOT NULL,label TEXT NOT NULL,created INTEGER NOT NULL,last_used INTEGER);
        CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys(user_id);
        CREATE TABLE IF NOT EXISTS passkey_challenges (binding TEXT PRIMARY KEY,kind TEXT NOT NULL,user_id INTEGER,origin TEXT NOT NULL,challenge BLOB NOT NULL,expires INTEGER NOT NULL);
        """)
        db.execute("DELETE FROM portal_config WHERE name LIKE 'mfa_pending:%'")
        db.executescript("""
        CREATE TABLE IF NOT EXISTS character_claims (guild_id TEXT NOT NULL REFERENCES guilds(id),character_key TEXT NOT NULL,user_id INTEGER NOT NULL REFERENCES users(id),name TEXT NOT NULL,PRIMARY KEY(guild_id,character_key));
        CREATE TABLE IF NOT EXISTS claim_requests (id INTEGER PRIMARY KEY,guild_id TEXT NOT NULL REFERENCES guilds(id),user_id INTEGER NOT NULL REFERENCES users(id),main_key TEXT NOT NULL,names TEXT NOT NULL,created INTEGER NOT NULL,UNIQUE(guild_id,user_id,main_key));
        CREATE TABLE IF NOT EXISTS account_calendars (digest TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),mode TEXT NOT NULL,created INTEGER NOT NULL);
        """)
        db.execute("INSERT OR IGNORE INTO portal_config VALUES ('session_secret',?)",(secrets.token_hex(32),))
        for realm,name in db.execute("SELECT realm,guild FROM snapshots").fetchall():
            db.execute("INSERT OR IGNORE INTO guilds(id,realm,name) VALUES (?,?,?)",(secrets.token_urlsafe(15),realm,name))
        app.secret_key = db.execute("SELECT value FROM portal_config WHERE name='session_secret'").fetchone()[0]
    app.config.update(SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=True,SESSION_COOKIE_SAMESITE="Lax",PERMANENT_SESSION_LIFETIME=dt.timedelta(hours=12))

    app.config.setdefault("PASSKEY_ORIGIN",os.environ.get("GUILDWATCH_PASSKEY_ORIGIN","https://guildsync.motrish.de"))
    app.config.setdefault("GUILD_STORAGE_LIMIT",16*1024*1024)
    app.config.setdefault("GUILD_DAILY_UPLOAD_LIMIT",64*1024*1024)
    def session_record(db,verified=True):
        sid=session.get("sid")
        if not isinstance(sid,str) or len(sid)>100:return None
        db.row_factory=sqlite3.Row
        row=db.execute("SELECT u.*,s.verified,s.credential FROM web_sessions s JOIN users u ON u.id=s.user_id WHERE s.digest=? AND s.expires>?",(digest(sid),int(time.time()))).fetchone()
        if not row or row["credential"]!=digest(row["password"]) or (verified and not row["verified"]):return None
        return row
    def begin_login(uid,password_hash,admin):
        sid=secrets.token_urlsafe(32)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current=db.execute("SELECT password,admin FROM users WHERE id=?",(uid,)).fetchone()
            if not current or current[0]!=password_hash or current[1]!=admin:abort(403)
            pending=bool(db.execute("SELECT 1 FROM admin_mfa WHERE user_id=?",(uid,)).fetchone())
            db.execute("DELETE FROM web_sessions WHERE expires<=?",(int(time.time()),))
            if session.get("sid"):db.execute("DELETE FROM web_sessions WHERE digest=?",(digest(session["sid"]),))
            db.execute("INSERT INTO web_sessions VALUES (?,?,?,?,?)",(digest(sid),uid,int(time.time())+(600 if pending else 43200),int(not pending),digest(password_hash)))
            audit(db,uid,"login.password" if pending else "login.success")
        session.clear();session["sid"]=sid;session.permanent=True
        return redirect(url_for("portal.mfa" if pending else "portal.dashboard"))
    def write_user(db):
        db.execute("BEGIN IMMEDIATE")
        user=session_record(db)
        if not user:abort(403)
        return user
    def write_owner(db,gid,action,admin_only=False):
        user=write_user(db)
        obj=db.execute("SELECT * FROM guilds WHERE id=?",(gid,)).fetchone()
        if not obj or (not user["admin"] and (admin_only or obj["owner"]!=user["id"])):abort(404)
        audit(db,user["id"],action,gid)
        return obj
    def rows(sql, params=()):
        with connect() as db:
            db.row_factory=sqlite3.Row
            return db.execute(sql,params).fetchall()
    def one(sql, params=()):
        result=rows(sql,params)
        return result[0] if result else None
    def digest(token):
        return hashlib.sha256(token.encode("utf-8")).hexdigest()
    def key_for(token,kind):
        if not isinstance(token,str) or len(token)>160: return None
        return one("SELECT k.*,g.realm,g.name,g.approved FROM guild_keys k JOIN guilds g ON g.id=k.guild_id WHERE digest=? AND kind=? AND revoked=0 AND approved=1",(digest(token),kind))
    def guild(gid):
        obj=one("SELECT * FROM guilds WHERE id=?",(gid,))
        if obj is None: abort(404)
        return obj
    def owner(obj):
        return bool(g.user and (g.user["admin"] or g.user["id"]==obj["owner"]))
    def manage(gid):
        obj=guild(gid)
        if not owner(obj): abort(404)
        return obj
    def can_view(obj):
        if owner(obj): return True
        if not obj["approved"]: return False
        if obj["visibility"] in ("public","unlisted"): return True
        return bool(g.user and one("SELECT 1 FROM members m JOIN guild_keys k ON k.id=m.key_id WHERE m.guild_id=? AND m.user_id=? AND k.revoked=0 AND k.kind='viewer'",(obj["id"],g.user["id"])))
    def require_login():
        if not g.user: abort(403)
    def rate(bucket, maximum=8, window=900):
        now=int(time.time())
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT start,count FROM attempts WHERE bucket=?",(bucket,)).fetchone()
            if row and now-row[0]<window:
                if row[1]>=maximum: abort(429)
                db.execute("UPDATE attempts SET count=count+1 WHERE bucket=?",(bucket,))
            else:
                db.execute("INSERT INTO attempts VALUES (?,?,1) ON CONFLICT(bucket) DO UPDATE SET start=excluded.start,count=1",(bucket,now))
            db.execute("DELETE FROM attempts WHERE start<?",(now-86400,))
    def form_user():
        username=request.form.get("username","").strip()
        password=request.form.get("password","")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,48}",username) or not 12<=len(password)<=128:
            abort(400,"Benutzername: 3–48 Zeichen. Passwort: 12–128 Zeichen.")
        return username,password
    @app.before_request
    def load_user():
        with connect() as db:g.user=session_record(db) if session.get("sid") else None
        if request.method=="POST" and not request.path.startswith("/api/"):
            token=session.get("csrf","")
            if not token or not hmac.compare_digest(token,request.form.get("csrf","")): abort(400,"Ungültiges Formular.")
    @app.context_processor
    def common():
        if "csrf" not in session: session["csrf"]=secrets.token_urlsafe(24)
        return dict(guild_nav=guild_nav,csrf=session["csrf"],user=({k:g.user[k] for k in ("id","username","admin")} if g.user else None))
    @app.after_request
    def headers(response):
        if request.is_secure:response.headers["Strict-Transport-Security"]="max-age=31536000"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        response.headers["Cache-Control"]="private, no-store"
        response.headers["Content-Security-Policy"]="default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        return response

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(409)
    @app.errorhandler(413)
    @app.errorhandler(429)
    @app.errorhandler(500)
    @app.errorhandler(503)
    def styled_error(error):
        code=error.code
        if request.path.startswith("/api/"):return jsonify(error=error.name),code
        labels={400:"Ungültige Eingabe",401:"Anmeldung erforderlich",403:"Kein Zugriff",404:"Seite nicht gefunden",405:"Aktion nicht verfügbar",409:"Konflikt",413:"Daten zu groß",429:"Zu viele Anfragen",500:"Interner Fehler",503:"Dienst nicht verfügbar"}
        detail="Die Anfrage konnte nicht verarbeitet werden."
        if code in (400,409,413,429):detail=error.description
        return render_template("portal.html",view="error",error_code=code,error_title=labels[code],error_detail=detail),code

    def raid_roles_visible(obj):
        row=one("SELECT visible FROM raid_role_visibility WHERE guild_id=?",(obj["id"],))
        return bool(row and row["visible"])
    def snapshot(obj, privileged=False):
        row=one("SELECT payload FROM snapshots WHERE realm=? COLLATE NOCASE AND guild=? COLLATE NOCASE",(obj["realm"],obj["name"]))
        data=json.loads(row["payload"]) if row else {"events":[],"exportedAt":0}
        hidden={r["event_id"] for r in rows("SELECT event_id FROM hidden_events WHERE guild_id=?",(obj["id"],))}
        now=dt.datetime.now(ZoneInfo(obj["timezone"])).replace(tzinfo=None)
        events=[]
        role_map={}
        if privileged or (obj["names"] and raid_roles_visible(obj)):
            roster=one("SELECT payload FROM ginvite_rosters WHERE guild_id=?",(obj["id"],))
            if roster: role_map={p["name"].casefold():p.get("role","") for p in json.loads(roster["payload"])}
        for e in data["events"]:
            is_hidden=e["id"] in hidden
            if not privileged and (is_hidden or (not obj["history"] and dt.datetime.fromisoformat(e["startTime"]).date()<now.date())): continue
            item={k:e.get(k,"") for k in ("id","title","startTime","eventType")}
            item["hidden"]=is_hidden
            if privileged or obj["description"]: item["description"]=e.get("description","")
            if e.get("participantsComplete") and isinstance(e.get("participants"),list):
                ps=e["participants"]
                if privileged or obj["counts"]:
                    item["participantCount"]=len(ps)
                    item["signedCount"]=sum(p.get("status") in (1,3,6) for p in ps)
                if e.get("participantsStale"): item["participantsStale"]=True
                if privileged or obj["names"]:
                    item["participantsComplete"]=True
                    item["participants"]=[{k:p[k] for k in ("name","class","className","status","level") if k in p and (privileged or k=="name" or (k in ("class","className") and obj["classes"]) or (k=="status" and obj["statuses"]) or (k=="level" and obj["levels"]))} for p in ps]
                    if role_map:
                        for p in item["participants"]:
                            p["role"]=role_map.get(p["name"].casefold(),"")
            events.append(item)
        return dict(guild=obj["name"],realm=obj["realm"],guildId=obj["id"],exportedAt=data["exportedAt"],events=sorted(events,key=lambda e:e["startTime"]))

    @bp.get("/")
    def home():
        q=request.args.get("q","").strip()[:100]
        gs=rows("SELECT * FROM guilds WHERE approved=1 AND visibility='public' ORDER BY name")
        if q: gs=[obj for obj in gs if q.casefold() in obj["name"].casefold()]
        return render_template("portal.html",view="home",guilds=gs,q=q)
    @bp.route("/setup",methods=["GET","POST"])
    def setup():
        if one("SELECT id FROM users WHERE admin=1"): abort(404)
        if request.method=="POST":
            rate("setup:"+str(request.remote_addr))
            username,password=form_user()
            token=request.form.get("token","")
            hashed=one("SELECT value FROM portal_config WHERE name='setup_token'")
            if not hashed or not hmac.compare_digest(hashed["value"],digest(token)): abort(403)
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                if db.execute("SELECT id FROM users WHERE admin=1").fetchone(): abort(409)
                if not db.execute("DELETE FROM portal_config WHERE name='setup_token' AND value=?",(digest(token),)).rowcount: abort(403)
                uid=db.execute("INSERT INTO users(username,password,admin) VALUES (?,?,1)",(username,generate_password_hash(password))).lastrowid
            return begin_login(uid,one("SELECT password FROM users WHERE id=?",(uid,))["password"],1)
        return render_template("portal.html",view="setup")
    @bp.route("/register",methods=["GET","POST"])
    def register():
        if not one("SELECT id FROM users WHERE admin=1"): abort(403)
        if request.method=="POST":
            rate("register:"+str(request.remote_addr),10,3600)
            username,password=form_user()
            try:
                with connect() as db:
                    uid=db.execute("INSERT INTO users(username,password) VALUES (?,?)",(username,generate_password_hash(password))).lastrowid
            except sqlite3.IntegrityError:
                abort(409,"Benutzername bereits vergeben.")
            return begin_login(uid,one("SELECT password FROM users WHERE id=?",(uid,))["password"],0)
        return render_template("portal.html",view="register")
    @bp.route("/login",methods=["GET","POST"])
    def login():
        if request.method=="POST":
            username=request.form.get("username","").strip()[:48]
            password=request.form.get("password","")
            rate("login-ip:"+str(request.remote_addr),40,900)
            rate("login-pair:"+str(request.remote_addr)+":"+digest(username.casefold()),8,900)
            u=one("SELECT * FROM users WHERE username=?",(username,))
            if not u or len(password)>128 or not check_password_hash(u["password"],password):
                flash("Anmeldung fehlgeschlagen.")
            else:
                return begin_login(u["id"],u["password"],u["admin"])
        return render_template("portal.html",view="login")
    @bp.route("/mfa",methods=["GET","POST"])
    def mfa():
        with connect() as db:pending=session_record(db,False)
        if not pending or pending["verified"]:abort(403)
        uid=pending["id"]
        row=one("SELECT secret FROM admin_mfa WHERE user_id=?",(uid,))
        # Old unfinished mandatory enrollments are no longer required.
        if not row:
            with connect() as db:
                db.execute("DELETE FROM web_sessions WHERE digest=?",(digest(session["sid"]),))
            session.clear()
            return redirect(url_for("portal.login"))
        if request.method=="POST":
            rate("mfa:"+str(uid),8,600)
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                current=session_record(db,False)
                if not current or current["id"]!=uid or current["verified"]:abort(403)
                configured=db.execute("SELECT secret FROM admin_mfa WHERE user_id=?",(uid,)).fetchone()
                if not configured or not consume(db,uid,configured[0],request.form.get("code","")):abort(403,"Ungültiger oder bereits verwendeter Code.")
                sid=rotate_session(db,current)
                audit(db,uid,"mfa.verify")
            session.clear();session["sid"]=sid;session.permanent=True
            return redirect(url_for("portal.dashboard"))
        return render_template("portal.html",view="mfa",enroll=False,mfa_secret="")
    def rotate_session(db,user):
        sid=secrets.token_urlsafe(32)
        if session.get("sid"):db.execute("DELETE FROM web_sessions WHERE digest=?",(digest(session["sid"]),))
        db.execute("DELETE FROM web_sessions WHERE expires<=?",(int(time.time()),))
        db.execute("INSERT INTO web_sessions VALUES (?,?,?,?,?)",(digest(sid),user["id"],int(time.time())+43200,1,digest(user["password"])))
        return sid
    def verify_password(user):
        password=request.form.get("password","")
        if not 1<=len(password)<=128 or not check_password_hash(user["password"],password):abort(403,"Passwort ungültig.")
    def verify_security(db,user):
        verify_password(user)
        configured=db.execute("SELECT secret FROM admin_mfa WHERE user_id=?",(user["id"],)).fetchone()
        if configured and not consume(db,user["id"],configured[0],request.form.get("code","")):abort(403,"Ungültiger oder bereits verwendeter Einmalcode.")
    @bp.post("/account/totp/start")
    def totp_start():
        require_login()
        rate("security:"+str(g.user["id"]),12,600)
        with connect() as db:
            user=write_user(db)
            verify_password(user)
            if db.execute("SELECT 1 FROM admin_mfa WHERE user_id=?",(user["id"],)).fetchone():abort(409)
            db.execute("DELETE FROM totp_enrollment WHERE expires<=? OR user_id=?",(int(time.time()),user["id"]))
            db.execute("INSERT INTO totp_enrollment VALUES (?,?,?,?)",(digest(session["sid"]),user["id"],new_secret(),int(time.time())+600))
        return redirect(url_for("portal.account"))
    @bp.post("/account/totp/enable")
    def totp_enable():
        require_login()
        rate("security:"+str(g.user["id"]),12,600)
        with connect() as db:
            user=write_user(db)
            verify_password(user)
            pending=db.execute("SELECT secret FROM totp_enrollment WHERE binding=? AND user_id=? AND expires>?",(digest(session["sid"]),user["id"],int(time.time()))).fetchone()
            if not pending or db.execute("SELECT 1 FROM admin_mfa WHERE user_id=?",(user["id"],)).fetchone():abort(409)
            db.execute("INSERT INTO admin_mfa(user_id,secret) VALUES (?,?)",(user["id"],pending[0]))
            if not consume(db,user["id"],pending[0],request.form.get("code","")):abort(403,"Ungültiger Einmalcode.")
            db.execute("DELETE FROM totp_enrollment WHERE user_id=?",(user["id"],))
            db.execute("DELETE FROM web_sessions WHERE user_id=?",(user["id"],))
            audit(db,user["id"],"mfa.enroll")
        session.clear()
        return redirect(url_for("portal.login"))
    @bp.post("/account/totp/disable")
    def totp_disable():
        require_login()
        rate("security:"+str(g.user["id"]),12,600)
        with connect() as db:
            user=write_user(db)
            verify_security(db,user)
            db.execute("DELETE FROM admin_mfa WHERE user_id=?",(user["id"],))
            db.execute("DELETE FROM totp_enrollment WHERE user_id=?",(user["id"],))
            db.execute("DELETE FROM web_sessions WHERE user_id=?",(user["id"],))
            audit(db,user["id"],"mfa.disable")
        session.clear()
        return redirect(url_for("portal.login"))
    def passkey_context():
        origin=app.config["PASSKEY_ORIGIN"]
        try:parts=urlsplit(origin)
        except (ValueError,TypeError):abort(503)
        if (parts.scheme!="https" and not (parts.scheme=="http" and parts.hostname=="localhost")) or not parts.hostname or parts.username or parts.password or parts.path or parts.query or parts.fragment:abort(503)
        if request.host_url.rstrip("/")!=origin:abort(400,"Passkeys sind nur unter der konfigurierten HTTPS-Adresse verfügbar.")
        return origin,parts.hostname
    def challenge_binding(kind):
        return digest(kind+":"+session["csrf"]+":"+str(session.get("sid","")))
    def save_challenge(db,kind,uid,origin,challenge):
        now=int(time.time())
        db.execute("DELETE FROM passkey_challenges WHERE expires<=?",(now,))
        db.execute("INSERT INTO passkey_challenges VALUES (?,?,?,?,?,?) ON CONFLICT(binding) DO UPDATE SET kind=excluded.kind,user_id=excluded.user_id,origin=excluded.origin,challenge=excluded.challenge,expires=excluded.expires",(challenge_binding(kind),kind,uid,origin,challenge,now+180))
    def take_challenge(kind,uid,origin):
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("DELETE FROM passkey_challenges WHERE binding=? AND kind=? RETURNING user_id,origin,challenge,expires",(challenge_binding(kind),kind)).fetchone()
        if not row or row[0]!=uid or row[1]!=origin or row[3]<=time.time():abort(403,"Passkey-Anfrage abgelaufen. Bitte erneut versuchen.")
        return row[2]
    def credential_input():
        raw=request.form.get("credential","")
        if not 0<len(raw)<=65536:abort(400)
        try:
            cred=json.loads(raw)
            if not isinstance(cred,dict) or not isinstance(cred.get("id"),str) or not 1<=len(cred["id"])<=2048:raise ValueError()
            client=json.loads(base64url_to_bytes(cred["response"]["clientDataJSON"]))
            if client.get("crossOrigin") or client.get("topOrigin"):raise ValueError()
            return cred
        except (ValueError,TypeError,KeyError,AttributeError):abort(400,"Ungültige Passkey-Antwort.")
    @bp.post("/account/passkeys/start")
    def passkey_register_start():
        require_login()
        origin,rp=passkey_context()
        rate("security:"+str(g.user["id"]),12,600)
        with connect() as db:
            user=write_user(db)
            verify_security(db,user)
            stored=db.execute("SELECT credential_id FROM passkeys WHERE user_id=?",(user["id"],)).fetchall()
            if len(stored)>=20:abort(429)
            options=generate_registration_options(rp_id=rp,rp_name="Guildwatch",user_name=user["username"],user_id=user["id"].to_bytes(8,"big"),authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED),exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(p[0])) for p in stored],timeout=120000)
            save_challenge(db,"register",user["id"],origin,options.challenge)
        return jsonify(json.loads(options_to_json(options)))
    @bp.post("/account/passkeys/finish")
    def passkey_register_finish():
        require_login()
        origin,rp=passkey_context()
        rate("passkey-register-finish:"+str(g.user["id"]),12,600)
        challenge=take_challenge("register",g.user["id"],origin)
        cred=credential_input()
        try:
            verified=verify_registration_response(credential=cred,expected_challenge=challenge,expected_origin=origin,expected_rp_id=rp,require_user_verification=True)
        except Exception:abort(400,"Passkey konnte nicht verifiziert werden.")
        label=request.form.get("label","").strip()[:80] or "Passkey"
        with connect() as db:
            user=write_user(db)
            if db.execute("SELECT count(*) FROM passkeys WHERE user_id=?",(user["id"],)).fetchone()[0]>=20:abort(429)
            try:
                db.execute("INSERT INTO passkeys VALUES (?,?,?,?,?,?,?,NULL)",(bytes_to_base64url(verified.credential_id),user["id"],rp,verified.credential_public_key,verified.sign_count,label,int(time.time())))
            except sqlite3.IntegrityError:abort(409,"Passkey bereits registriert.")
            audit(db,user["id"],"passkey.register")
        return jsonify(ok=True)
    @bp.post("/login/passkey/start")
    def passkey_login_start():
        origin,rp=passkey_context()
        rate("passkey-login-ip:"+str(request.remote_addr),40,600)
        options=generate_authentication_options(rp_id=rp,user_verification=UserVerificationRequirement.REQUIRED,timeout=120000)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            save_challenge(db,"login",None,origin,options.challenge)
        return jsonify(json.loads(options_to_json(options)))
    @bp.post("/login/passkey/finish")
    def passkey_login_finish():
        origin,rp=passkey_context()
        rate("passkey-finish-ip:"+str(request.remote_addr),40,600)
        challenge=take_challenge("login",None,origin)
        cred=credential_input()
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.row_factory=sqlite3.Row
            key=db.execute("SELECT * FROM passkeys WHERE credential_id=? AND rp_id=?",(cred["id"],rp)).fetchone()
            if not key:abort(403,"Passkey-Anmeldung fehlgeschlagen.")
            try:
                handle=cred["response"].get("userHandle")
                if not handle or base64url_to_bytes(handle)!=key["user_id"].to_bytes(8,"big"):raise ValueError()
                verified=verify_authentication_response(credential=cred,expected_challenge=challenge,expected_origin=origin,expected_rp_id=rp,credential_public_key=key["public_key"],credential_current_sign_count=key["sign_count"],require_user_verification=True)
                if bytes_to_base64url(verified.credential_id)!=key["credential_id"]:raise ValueError()
            except Exception:abort(403,"Passkey-Anmeldung fehlgeschlagen.")
            user=db.execute("SELECT * FROM users WHERE id=?",(key["user_id"],)).fetchone()
            if not user:abort(403)
            db.execute("UPDATE passkeys SET sign_count=?,last_used=? WHERE credential_id=?",(verified.new_sign_count,int(time.time()),key["credential_id"]))
            sid=rotate_session(db,user)
            audit(db,user["id"],"passkey.login")
        session.clear();session["sid"]=sid;session.permanent=True
        return jsonify(ok=True,redirect=url_for("portal.dashboard"))
    @bp.post("/account/passkeys/revoke")
    def passkey_revoke():
        require_login()
        rate("security:"+str(g.user["id"]),12,600)
        with connect() as db:
            user=write_user(db)
            verify_security(db,user)
            if not db.execute("DELETE FROM passkeys WHERE credential_id=? AND user_id=?",(request.form.get("id",""),user["id"])).rowcount:abort(404)
            db.execute("DELETE FROM web_sessions WHERE user_id=? AND digest<>?",(user["id"],digest(session["sid"])))
            audit(db,user["id"],"passkey.revoke")
        return redirect(url_for("portal.account"))
    @bp.get("/security-audit")
    def security_audit():
        if not g.user or not g.user["admin"]:abort(404)
        return render_template("portal.html",view="security-audit",audit_rows=rows("SELECT stamp,actor,action,guild_id FROM security_audit ORDER BY id DESC LIMIT 200"))
    @bp.route("/account",methods=["GET","POST"])
    def account():
        require_login()
        if request.method=="POST":
            rate("password:"+str(g.user["id"]))
            old=request.form.get("old","")
            password=request.form.get("password","")
            if len(old)>128 or not check_password_hash(g.user["password"],old) or not 12<=len(password)<=128: abort(400,"Passwort ungültig.")
            hashed=generate_password_hash(password)
            with connect() as db:
                current=write_user(db)
                if current["password"]!=g.user["password"]:abort(409)
                configured=db.execute("SELECT secret FROM admin_mfa WHERE user_id=?",(current["id"],)).fetchone()
                if configured and not consume(db,current["id"],configured[0],request.form.get("code","")):abort(403,"Ungültiger Einmalcode.")
                db.execute("UPDATE users SET password=? WHERE id=?",(hashed,current["id"]))
                db.execute("DELETE FROM web_sessions WHERE user_id=?",(current["id"],))
                audit(db,current["id"],"password.change")
            session.clear()
            return redirect(url_for("portal.login"))
        uid=g.user["id"]
        configured=bool(one("SELECT 1 FROM admin_mfa WHERE user_id=?",(uid,)))
        pending=one("SELECT secret FROM totp_enrollment WHERE binding=? AND user_id=? AND expires>?",(digest(session["sid"]),uid,int(time.time()))) if not configured else None
        return render_template("portal.html",view="account",totp_enabled=configured,totp_pending=pending["secret"] if pending else "",passkeys=rows("SELECT credential_id,label,rp_id,created,last_used FROM passkeys WHERE user_id=? ORDER BY created",(uid,)),feeds=rows("SELECT p.digest,p.character,g.name FROM personal_feeds p JOIN guilds g ON p.guild_id=g.id WHERE p.user_id=?",(g.user["id"],)))
    @bp.post("/logout")
    def logout():
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if session.get("sid"):db.execute("DELETE FROM web_sessions WHERE digest=?",(digest(session["sid"]),))
            if g.user:audit(db,g.user["id"],"logout")
        session.clear()
        return redirect(url_for("portal.home"))
    @bp.get("/dashboard")
    def dashboard():
        require_login()
        gs=rows("SELECT * FROM guilds ORDER BY name") if g.user["admin"] else rows("SELECT * FROM guilds WHERE owner=? ORDER BY name",(g.user["id"],))
        member_guilds=rows("SELECT DISTINCT g.* FROM guilds g JOIN members m ON g.id=m.guild_id JOIN guild_keys k ON m.key_id=k.id WHERE m.user_id=? AND k.revoked=0 AND g.approved=1",(g.user["id"],))
        return render_template("portal.html",view="dashboard",guilds=gs,member_guilds=member_guilds)
    @bp.post("/guilds")
    def create_guild():
        require_login()
        rate("guild:"+str(g.user["id"]),20,3600)
        name=request.form.get("name","").strip()
        realm=realm_identity(request.form.get("region"),request.form.get("ruleset"),request.form.get("faction"))
        if not 1<=len(name)<=200 or not realm: abort(400,"Region, Regelwerk und Fraktion auswählen.")
        gid=secrets.token_urlsafe(15)
        try:
            with connect() as db:
                current=write_user(db)
                db.execute("INSERT INTO guilds(id,realm,name,owner,approved) VALUES (?,?,?,?,?)",(gid,realm,name,current["id"],int(current["admin"])))
                audit(db,current["id"],"guild.create",gid)
        except sqlite3.IntegrityError:
            abort(409,"Gilde existiert bereits. Bitte Plattformadministrator kontaktieren.")
        return redirect(url_for("portal.settings",gid=gid))
    @bp.post("/guild/<gid>/approve")
    def approve(gid):
        if not g.user or not g.user["admin"]: abort(403)
        guild(gid)
        username=request.form.get("owner","").strip()
        u=one("SELECT id FROM users WHERE username=?",(username,))
        if not u: abort(400,"Unbekannter Benutzer.")
        with connect() as db:
            write_owner(db,gid,"guild.approve",True)
            db.execute("UPDATE guilds SET approved=1,owner=? WHERE id=?",(u["id"],gid))
            db.execute("DELETE FROM personal_feeds WHERE guild_id=?",(gid,))
            db.execute("DELETE FROM character_claims WHERE guild_id=?",(gid,))
            db.execute("DELETE FROM claim_requests WHERE guild_id=?",(gid,))
            db.execute("UPDATE guild_keys SET revoked=1 WHERE guild_id=?",(gid,))
            db.execute("UPDATE discord_config SET enabled=0 WHERE guild_id=?",(gid,))
        return redirect(url_for("portal.settings",gid=gid))
    def module_visible(obj,module):
        row=one("SELECT visible FROM guild_view_visibility WHERE guild_id=? AND module=?",(obj["id"],module))
        return bool(row and row["visible"])
    def guild_nav(obj):
        if not can_view(obj): return []
        gid=obj["id"]; privileged=owner(obj)
        result=[("overview","Übersicht",url_for("portal.guild_overview",gid=gid))]
        for module in ("community","groups"):
            if privileged or module_visible(obj,module):
                result.append((module,MODULES[module][0],url_for("portal.module_page",gid=gid,module=module)))
        result.append(("guild","Kalender",url_for("portal.guild_page",gid=gid)))
        if privileged or module_visible(obj,"loot"):result.append(("loot",MODULES["loot"][0],url_for("portal.module_page",gid=gid,module="loot")))
        if privileged or roster_visible(obj):result.append(("roster","Mitglieder",url_for("portal.roster_page",gid=gid)))
        if privileged or recipes_visible(obj):result.append(("recipes","Rezepte & Berufe",url_for("portal.recipe_page",gid=gid)))
        if privileged or module_visible(obj,"wishlist"):result.append(("wishlist",MODULES["wishlist"][0],url_for("portal.module_page",gid=gid,module="wishlist")))
        if privileged:
            result.append(("claims","Charakterzuordnung",url_for("portal.claim_admin",gid=gid)))
            result.append(("settings","Einstellungen",url_for("portal.settings",gid=gid)))
        return result
    @bp.get("/guild/<gid>/overview")
    def guild_overview(gid):
        obj=guild(gid)
        if not can_view(obj):abort(404)
        data=snapshot(obj,owner(obj))
        roster=ginvite_roster(obj)
        community=None
        if owner(obj) or module_visible(obj,"community"):
            row=one("SELECT payload FROM guild_view_data WHERE guild_id=? AND module='community'",(gid,))
            community=json.loads(row["payload"])[:6] if row else []
            for entry in community:entry["segments"]=community_segments(entry.get("detail",""),roster["characters"] if roster else [])
        return render_template("portal.html",view="overview",guild=obj,data=data,roster=roster,community=community,manage=owner(obj))
    @bp.get("/guild/<gid>/modules/<module>")
    def module_page(gid,module):
        obj=guild(gid)
        if module not in MODULES or not can_view(obj) or not (owner(obj) or module_visible(obj,module)):abort(404)
        row=one("SELECT exported,payload FROM guild_view_data WHERE guild_id=? AND module=?",(gid,module))
        values=json.loads(row["payload"]) if row else []
        if module in ("loot","wishlist") and values and not app.testing:refresh_items(connect)
        items={r["id"]:dict(r) for r in rows("SELECT * FROM item_catalog")} if module in ("loot","wishlist") else {}
        q=request.args.get("q","").strip()[:150]
        enriched=[]
        roster=ginvite_roster(obj) if module=="community" else None
        community_chars=roster["characters"] if roster else []
        for v in values:
            if module=="community":v["segments"]=community_segments(v.get("detail",""),community_chars)
            item=items.get(v["itemId"],{})
            v["itemName"]=item.get("name","Item #"+str(v["itemId"]) if v["itemId"] else "")
            v["icon"]=item.get("icon",FALLBACK)
            v["quality"]=item.get("quality",v["value"] if module=="loot" else 1)
            if not q or all(w in (" ".join(str(v[k]) for k in ("title","character","detail","itemName","itemId"))).casefold() for w in q.casefold().split()):enriched.append(v)
        enriched.sort(key=lambda v:-v["timestamp"])
        total=len(enriched)
        pages=max(1,(total+49)//50)
        page=min(pages,max(1,request.args.get("page",1,type=int)))
        # Wishlist's right side groups demand by item, within the authorized snapshot.
        demand={}
        if module=="wishlist":
            for v in enriched:
                if not v["itemId"]:continue
                entry=demand.setdefault(v["itemId"],dict(name=v["itemName"],icon=v["icon"],quality=v["quality"],people=set(),id=v["itemId"]))
                entry["people"].add(v["character"])
        return render_template("portal.html",view="module",module=module,guild=obj,heading=MODULES[module][0],subtitle=MODULES[module][1],values=enriched[(page-1)*50:page*50],total=total,page=page,pages=pages,q=q,exported=row["exported"] if row else 0,demand=sorted(demand.values(),key=lambda d:(-len(d["people"]),d["name"].casefold())),manage=owner(obj))
    @bp.post("/guild/<gid>/discord")
    def discord_settings(gid):
        obj=manage(gid)
        if not obj["approved"]:abort(403)
        if request.form.get("action")=="bind":
            if not g.user["admin"]:abort(403)
            server_id=request.form.get("server_id","").strip()
            if not snowflake(server_id,False):abort(400,"Ungültige Discord-Server-ID.")
            try:
                with connect() as db:
                    write_owner(db,gid,"discord.bind",True)
                    old=db.execute("SELECT server_id FROM discord_config WHERE guild_id=?",(gid,)).fetchone()
                    if not old:
                        db.execute("INSERT INTO discord_config(guild_id,server_id) VALUES (?,?)",(gid,server_id))
                    elif old[0]!=server_id:
                        db.execute("UPDATE discord_config SET server_id=?,enabled=0,news_channel='',raid_channel='',recipe_channel='',event_news=0,loot_news=0,participant_names=0 WHERE guild_id=?",(server_id,gid))
            except sqlite3.IntegrityError:abort(409,"Discord-Server ist bereits einer anderen Gilde zugeordnet.")
        else:
            channels=[request.form.get(k,"").strip() for k in ("news_channel","raid_channel","recipe_channel")]
            if not all(snowflake(k) for k in channels):abort(400,"Ungültige Discord-Kanal-ID.")
            flags=[int(k in request.form) for k in ("enabled","event_news","loot_news","participant_names")]
            with connect() as db:
                current=write_owner(db,gid,"discord.settings")
                if not current["approved"]:abort(403)
                if not db.execute("UPDATE discord_config SET news_channel=?,raid_channel=?,recipe_channel=?,enabled=?,event_news=?,loot_news=?,participant_names=? WHERE guild_id=?",(*channels,*flags,gid)).rowcount:abort(400,"Discord-Server zuerst durch Plattformadministrator zuordnen.")
        flash("Discord-Einstellungen gespeichert.")
        return redirect(url_for("portal.settings",gid=gid))
    @bp.post("/guild/<gid>/module-visibility")
    def module_settings(gid):
        manage(gid)
        with connect() as db:
            write_owner(db,gid,"module.settings")
            if request.form.get("delete") in MODULES:
                module=request.form["delete"]
                db.execute("DELETE FROM guild_view_data WHERE guild_id=? AND module=?",(gid,module))
                db.execute("INSERT INTO guild_view_visibility VALUES (?,?,0) ON CONFLICT(guild_id,module) DO UPDATE SET visible=0",(gid,module))
            else:
                for module in MODULES:
                    db.execute("INSERT INTO guild_view_visibility VALUES (?,?,?) ON CONFLICT(guild_id,module) DO UPDATE SET visible=excluded.visible",(gid,module,int(module in request.form)))
        return redirect(url_for("portal.settings",gid=gid))
    def recipes_visible(obj):
        row=one("SELECT visible FROM recipe_visibility WHERE guild_id=?",(obj["id"],))
        return bool(row and row["visible"])
    @bp.get("/guild/<gid>/recipes")
    def recipe_page(gid):
        obj=guild(gid)
        if not can_view(obj) or not (owner(obj) or recipes_visible(obj)): abort(404)
        crafters=[json.loads(r["payload"]) for r in rows("SELECT payload FROM ginvite_crafters WHERE guild_id=?",(gid,))]
        if crafters and not app.testing:
            refresh_catalog(connect)
            refresh_items(connect)
        catalog=rows("SELECT spell,item,name,english,profession FROM recipe_catalog")
        q=request.args.get("q","").strip()[:150]
        prof=request.args.get("profession","")[:10]
        char=request.args.get("character","").strip()[:200]
        items={r["id"]:dict(r) for r in rows("SELECT * FROM item_catalog")}
        found,profs=search_recipes(crafters,catalog,q,prof,char,items)
        # Character details are only available when the viewer may see the roster.
        roster=ginvite_roster(obj)
        metadata={p["name"].casefold():p for p in roster["characters"]} if roster else {}
        def enrich(person):
            known=metadata.get(person["name"].casefold(),{})
            for field in ("classToken","level","role","specialization","main"):
                if field in known:person[field]=known[field]
            return person
        overview={}
        for crafter in crafters:
            for p in crafter["professions"]:
                pid=p["professionId"]
                entry=overview.setdefault(pid,dict(id=pid,name=PROFESSIONS.get(pid,("",p["name"]))[1],people=[],recipes=set()))
                entry["people"].append(enrich(dict(name=crafter["name"],skill=p["skill"],maxSkill=p["maxSkill"],count=len(p["recipes"]))))
                entry["recipes"].update((r["spellId"],r["itemId"]) for r in p["recipes"])
        for entry in overview.values():
            entry["people"].sort(key=lambda p:(-p["skill"],p["name"].casefold()))
            entry["count"]=len(entry["recipes"])
        profession_overview=sorted(overview.values(),key=lambda p:p["name"].casefold())
        selected=request.args.get("selected","")[:70]
        selected_recipe=next((r for r in found if r["key"]==selected),None)
        # Character filter must not remove available profession choices.
        if char: _,profs=search_recipes(crafters,[],"","","")
        page=max(1,request.args.get("page",1,type=int))
        pages=max(1,(len(found)+49)//50)
        page=min(page,pages)
        for recipe in found[(page-1)*50:page*50]:
            for person in recipe["crafters"]:enrich(person)
        total=len(found)
        resolved=sum(r["resolved"] for r in found)
        return render_template("portal.html",view="recipes",guild=obj,recipes=found[(page-1)*50:page*50],professions=profs,q=q,profession=prof,character=char,page=page,pages=pages,total=total,resolved=resolved,crafter_count=len(crafters),show_recipes=True,manage=owner(obj),catalog_ready=bool(catalog),profession_overview=profession_overview,selected_recipe=selected_recipe,show_roster=bool(owner(obj) or roster_visible(obj)))
    @bp.post("/guild/<gid>/recipe-visibility")
    def recipe_settings(gid):
        manage(gid)
        with connect() as db:
            write_owner(db,gid,"recipe.settings")
            db.execute("INSERT INTO recipe_visibility VALUES (?,?) ON CONFLICT(guild_id) DO UPDATE SET visible=excluded.visible",(gid,int("visible" in request.form and request.form.get("delete")!="1")))
            if request.form.get("delete")=="1":
                db.execute("DELETE FROM ginvite_crafters WHERE guild_id=?",(gid,))
        return redirect(url_for("portal.settings",gid=gid))
    def roster_visible(obj):
        row=one("SELECT visible FROM ginvite_visibility WHERE guild_id=?",(obj["id"],))
        return bool(row and row["visible"])
    def ginvite_roster(obj):
        if not can_view(obj) or not (owner(obj) or roster_visible(obj)): return None
        row=one("SELECT exported,payload FROM ginvite_rosters WHERE guild_id=?",(obj["id"],))
        calendar_row=one("SELECT exported,payload FROM snapshots WHERE realm=? COLLATE NOCASE AND guild=? COLLATE NOCASE",(obj["realm"],obj["name"]))
        native=json.loads(calendar_row["payload"]).get("guildMembers",[]) if calendar_row else []
        if not row and not native:return None
        characters=json.loads(row["payload"]) if row else []
        by_name={p["name"].casefold():p for p in characters}
        for member in native:
            key=member["name"].casefold()
            p=by_name.get(key)
            if p is None:
                p=dict(name=member["name"],role="",specialization="",main="")
                by_name[key]=p
                characters.append(p)
            p["classToken"]=member["classToken"]
            if not p.get("level") or calendar_row["exported"]>=(row["exported"] if row else 0):
                p["level"]=member["level"]
        return dict(exportedAt=max(row["exported"] if row else 0,calendar_row["exported"] if native else 0),characters=characters,groups=group_characters(characters))
    def member_of(db,gid,uid):
        return bool(db.execute("""SELECT 1 FROM guilds g WHERE g.id=? AND g.approved=1 AND
        (g.owner=? OR EXISTS(SELECT 1 FROM members m JOIN guild_keys k ON k.id=m.key_id WHERE m.guild_id=g.id AND m.user_id=? AND k.guild_id=g.id AND k.kind='viewer' AND k.revoked=0))""",(gid,uid,uid)).fetchone())
    def claim_groups(db,obj):
        row=db.execute("SELECT payload FROM ginvite_rosters WHERE guild_id=?",(obj["id"],)).fetchone()
        native=db.execute("SELECT payload FROM snapshots WHERE realm=? COLLATE NOCASE AND guild=? COLLATE NOCASE",(obj["realm"],obj["name"])).fetchone()
        people=json.loads(row[0]) if row else []
        names={p["name"].casefold() for p in people}
        for p in json.loads(native[0]).get("guildMembers",[]) if native else []:
            if p["name"].casefold() not in names:people.append(p)
        return group_characters(people)
    def find_group(db,obj,key):
        for group in claim_groups(db,obj):
            if key in {p["name"].casefold() for p in [group["main"]]+group["twinks"]}:return group
        return None
    def owned_characters(uid):
        with connect() as db:
            db.row_factory=sqlite3.Row
            claims=db.execute("SELECT c.*,g.name AS guild_name,g.realm FROM character_claims c JOIN guilds g ON c.guild_id=g.id WHERE c.user_id=? AND g.approved=1 ORDER BY g.name,c.name",(uid,)).fetchall()
            return [dict(p) for p in claims if member_of(db,p["guild_id"],uid)]
    @bp.get("/guild/<gid>/character/<path:name>")
    def character_page(gid,name):
        if len(name)>200:abort(404)
        obj=guild(gid)
        roster=ginvite_roster(obj)
        if not roster:abort(404)
        person=next((p for p in roster["characters"] if p["name"].casefold()==name.casefold()),None)
        if not person:abort(404)
        group=next((x for x in roster["groups"] if person["name"].casefold() in {p["name"].casefold() for p in [x["main"]]+x["twinks"]}),None)
        key=person["name"].casefold()
        privileged=owner(obj)
        profs=[];recipe_list=[];wish=[];loot_rows=[]
        items={}
        if privileged or recipes_visible(obj) or module_visible(obj,"wishlist") or module_visible(obj,"loot"):
            items={r["id"]:dict(r) for r in rows("SELECT * FROM item_catalog")}
        if privileged or recipes_visible(obj):
            crafter=one("SELECT payload FROM ginvite_crafters WHERE guild_id=? AND character_key=?",(gid,key))
            if crafter:
                data=json.loads(crafter["payload"]);profs=data["professions"]
                recipe_list,_=search_recipes([data],rows("SELECT spell,item,name,english,profession FROM recipe_catalog"),items=items)
        for module,target in (("wishlist",wish),("loot",loot_rows)):
            if not (privileged or module_visible(obj,module)):continue
            row=one("SELECT payload FROM guild_view_data WHERE guild_id=? AND module=?",(gid,module))
            for v in json.loads(row["payload"]) if row else []:
                if v["character"].casefold()!=key:continue
                meta=items.get(v["itemId"],{})
                target.append(dict(v,itemName=meta.get("name","Item #"+str(v["itemId"])),icon=meta.get("icon",FALLBACK),quality=meta.get("quality",1)))
        with connect() as db:can_claim=bool(g.user and member_of(db,gid,g.user["id"]))
        claimed=one("SELECT user_id FROM character_claims WHERE guild_id=? AND character_key=?",(gid,key))
        # Optional Blizzard API is consulted only for an authorized visible profile.
        from armory import equipment
        gear=equipment(connect,obj["realm"],person["name"],person.get("classToken",""),testing=app.testing)
        return render_template("portal.html",view="character",guild=obj,person=person,group=group,profs=profs,character_recipes=recipe_list[:100],recipe_total=len(recipe_list),wish=wish[:100],character_loot=sorted(loot_rows,key=lambda v:-v["timestamp"])[:30],gear=gear,can_claim=can_claim,claimed=bool(claimed),own_claim=bool(claimed and g.user and claimed["user_id"]==g.user["id"]),manage=privileged)
    @bp.post("/guild/<gid>/claim")
    def claim(gid):
        require_login()
        rate("claim:"+str(g.user["id"]),10,3600)
        name=request.form.get("name","")
        if not 0<len(name)<=200:abort(400)
        with connect() as db:
            user=write_user(db)
            obj=db.execute("SELECT * FROM guilds WHERE id=?",(gid,)).fetchone()
            if not obj or not member_of(db,gid,user["id"]):abort(404)
            if obj["owner"]!=user["id"] and not user["admin"] and not db.execute("SELECT 1 FROM ginvite_visibility WHERE guild_id=? AND visible=1",(gid,)).fetchone():abort(404)
            group=find_group(db,obj,name.casefold())
            if not group:abort(404)
            people=[group["main"]]+group["twinks"]
            keys=[p["name"].casefold() for p in people]
            if len(keys)>100:abort(400)
            for key in keys:
                existing=db.execute("SELECT user_id FROM character_claims WHERE guild_id=? AND character_key=?",(gid,key)).fetchone()
                if existing and existing[0]!=user["id"]:abort(409,"Mindestens ein Charakter ist bereits einem anderen Account zugeordnet.")
            if db.execute("SELECT count(*) FROM claim_requests WHERE user_id=?",(user["id"],)).fetchone()[0]>=20 and not db.execute("SELECT 1 FROM claim_requests WHERE guild_id=? AND user_id=? AND main_key=?",(gid,user["id"],keys[0])).fetchone():abort(429)
            db.execute("INSERT INTO claim_requests(guild_id,user_id,main_key,names,created) VALUES (?,?,?,?,?) ON CONFLICT(guild_id,user_id,main_key) DO UPDATE SET names=excluded.names,created=excluded.created",(gid,user["id"],keys[0],json.dumps(keys),int(time.time())))
            audit(db,user["id"],"claim.request",gid)
        flash("Antrag auf Main- und Twink-Zuordnung erstellt.")
        return redirect(url_for("portal.my_characters"))
    @bp.get("/guild/<gid>/claims")
    def claim_admin(gid):
        obj=manage(gid)
        requests=rows("SELECT c.*,u.username FROM claim_requests c JOIN users u ON u.id=c.user_id WHERE guild_id=? ORDER BY created",(gid,))
        pending=[dict(r,characters=json.loads(r["names"])) for r in requests]
        assigned=rows("SELECT c.*,u.username FROM character_claims c JOIN users u ON u.id=c.user_id WHERE guild_id=? ORDER BY c.name",(gid,))
        return render_template("portal.html",view="claims",guild=obj,pending=pending,assigned=assigned)
    @bp.post("/guild/<gid>/claims/<int:rid>")
    def decide_claim(gid,rid):
        action=request.form.get("action")
        if action not in ("approve","reject"):abort(400)
        with connect() as db:
            obj=write_owner(db,gid,"claim."+action)
            row=db.execute("SELECT * FROM claim_requests WHERE id=? AND guild_id=?",(rid,gid)).fetchone()
            if not row:abort(404)
            if action=="approve":
                if not member_of(db,gid,row["user_id"]):abort(409,"Mitgliedschaft nicht mehr gültig.")
                group=find_group(db,obj,row["main_key"])
                if not group:abort(409,"Charaktergruppe nicht mehr verfügbar.")
                people=[group["main"]]+group["twinks"]
                if {p["name"].casefold() for p in people}!=set(json.loads(row["names"])) or group["main"]["name"].casefold()!=row["main_key"]:abort(409,"Charaktergruppe geändert; neuen Antrag anfordern.")
                existing_count=db.execute("SELECT count(*) FROM character_claims WHERE user_id=?",(row["user_id"],)).fetchone()[0]
                new_count=sum(1 for p in people if not db.execute("SELECT 1 FROM character_claims WHERE guild_id=? AND character_key=?",(gid,p["name"].casefold())).fetchone())
                if existing_count+new_count>200:abort(429,"Maximale Charakteranzahl erreicht.")
                for p in people:
                    key=p["name"].casefold()
                    old=db.execute("SELECT user_id FROM character_claims WHERE guild_id=? AND character_key=?",(gid,key)).fetchone()
                    if old and old[0]!=row["user_id"]:abort(409,"Charakter bereits zugeordnet.")
                    db.execute("INSERT OR IGNORE INTO character_claims VALUES (?,?,?,?)",(gid,key,row["user_id"],p["name"]))
            db.execute("DELETE FROM claim_requests WHERE id=?",(rid,))
        return redirect(url_for("portal.claim_admin",gid=gid))
    @bp.post("/guild/<gid>/claim-release")
    def release_claim(gid):
        name=request.form.get("name","").casefold()
        with connect() as db:
            user=write_user(db)
            obj=db.execute("SELECT * FROM guilds WHERE id=?",(gid,)).fetchone()
            if not obj:abort(404)
            if user["admin"] or obj["owner"]==user["id"]:
                db.execute("DELETE FROM character_claims WHERE guild_id=? AND character_key=?",(gid,name))
            else:db.execute("DELETE FROM character_claims WHERE guild_id=? AND character_key=? AND user_id=?",(gid,name,user["id"]))
            audit(db,user["id"],"claim.release",gid)
        return redirect(url_for("portal.my_characters"))
    def personal_events(uid,mode,limit=5000):
        """Read claims, membership and calendar visibility in the same SQLite snapshot."""
        result=[]
        with connect() as db:
            db.execute("BEGIN")
            db.row_factory=sqlite3.Row
            groups={}
            for row in db.execute("""SELECT c.guild_id,c.character_key,g.realm,g.name,g.timezone FROM character_claims c
              JOIN guilds g ON g.id=c.guild_id
              WHERE c.user_id=? AND g.approved=1 AND g.calendar=1 AND g.names=1 AND g.statuses=1
              AND (g.owner=? OR EXISTS(SELECT 1 FROM members m JOIN guild_keys k ON k.id=m.key_id
                 WHERE m.guild_id=g.id AND m.user_id=? AND k.guild_id=g.id AND k.kind='viewer' AND k.revoked=0))
              ORDER BY g.id,c.character_key""",(uid,uid,uid)):
                if row["guild_id"] not in groups:groups[row["guild_id"]]=(row,set())
                groups[row["guild_id"]][1].add(row["character_key"])
            for gid,(obj,keys) in groups.items():
                snap=db.execute("SELECT payload FROM snapshots WHERE realm=? COLLATE NOCASE AND guild=? COLLATE NOCASE",(obj["realm"],obj["name"])).fetchone()
                if not snap:continue
                data=json.loads(snap[0])
                hidden={r[0] for r in db.execute("SELECT event_id FROM hidden_events WHERE guild_id=?",(gid,))}
                tz=ZoneInfo(obj["timezone"])
                now=dt.datetime.now(tz).date()
                stamp=dt.datetime.fromtimestamp(data["exportedAt"],dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                for e in data["events"]:
                    local=dt.datetime.fromisoformat(e["startTime"])
                    if e["id"] in hidden or local.date()<now or not e.get("participantsComplete"):continue
                    matched=[p for p in e.get("participants",[]) if p["name"].casefold() in keys and (mode=="all" or p.get("status") in (1,3,6))]
                    if not matched:continue
                    start=local.replace(tzinfo=tz).astimezone(dt.timezone.utc)
                    result.append(dict(guild_id=gid,guild=obj["name"],id=e["id"],title=e["title"],start=start.strftime("%Y%m%dT%H%M%SZ"),display_start=local.strftime("%d.%m.%Y %H:%M")+" · "+obj["timezone"],stamp=stamp,people=matched))
        result.sort(key=lambda e:(e["start"],e["guild_id"],e["id"]))
        return result[:limit]
    @bp.get("/my-characters")
    def my_characters():
        require_login()
        uid=g.user["id"]
        mode=request.args.get("mode","all")
        if mode not in ("all","accepted"):mode="all"
        return render_template("portal.html",view="my-characters",my_events=personal_events(uid,mode,50),calendar_mode=mode,claims=owned_characters(uid),pending=rows("SELECT c.*,g.name AS guild_name FROM claim_requests c JOIN guilds g ON c.guild_id=g.id WHERE c.user_id=?",(uid,)),account_feeds=rows("SELECT digest,mode,created FROM account_calendars WHERE user_id=?",(uid,)))
    @bp.post("/my-characters/calendar")
    def account_calendar_create():
        mode=request.form.get("mode")
        if mode not in ("all","accepted"):abort(400)
        token="gwa_"+secrets.token_urlsafe(32)
        with connect() as db:
            user=write_user(db)
            if db.execute("SELECT count(*) FROM account_calendars WHERE user_id=?",(user["id"],)).fetchone()[0]>=10:abort(429)
            db.execute("INSERT INTO account_calendars VALUES (?,?,?,?)",(digest(token),user["id"],mode,int(time.time())))
            audit(db,user["id"],"calendar.create")
        return render_template("portal.html",view="account-calendar-key",calendar_token=token)
    @bp.post("/my-characters/calendar/revoke")
    def account_calendar_revoke():
        with connect() as db:
            user=write_user(db)
            db.execute("DELETE FROM account_calendars WHERE digest=? AND user_id=?",(request.form.get("id",""),user["id"]))
            audit(db,user["id"],"calendar.revoke")
        return redirect(url_for("portal.my_characters"))
    @bp.get("/my-calendar/<token>.ics")
    def account_calendar(token):
        if len(token)>100:abort(404)
        rate("account-calendar-ip:"+str(request.remote_addr),120,60)
        row=one("SELECT * FROM account_calendars WHERE digest=?",(digest(token),))
        if not row:abort(404)
        lines=["BEGIN:VCALENDAR","VERSION:2.0","PRODID:-//Guildwatch//Personal Calendar//DE","CALSCALE:GREGORIAN","X-WR-CALNAME:Guildwatch"]
        for e in personal_events(row["user_id"],row["mode"]):
            uid=hashlib.sha256((e["guild_id"]+":"+e["id"]).encode()).hexdigest()+"@guildwatch"
            lines+=["BEGIN:VEVENT","UID:"+uid,"DTSTAMP:"+e["stamp"],"DTSTART:"+e["start"],"SUMMARY:"+escape_ics(e["title"]),"DESCRIPTION:"+escape_ics(e["guild"]+" · "+", ".join(p["name"] for p in e["people"])),"END:VEVENT"]
        lines.append("END:VCALENDAR")
        return Response("\r\n".join(fold(line) for line in lines)+"\r\n",mimetype="text/calendar")
    @bp.get("/guild/<gid>/roster")
    def roster_page(gid):
        obj=guild(gid)
        if not can_view(obj) or not (owner(obj) or roster_visible(obj)): abort(404)
        return render_template("portal.html",view="roster",guild=obj,roster=ginvite_roster(obj),manage=owner(obj),show_recipes=bool(owner(obj) or recipes_visible(obj)),show_roster=True)
    @bp.post("/guild/<gid>/roster-visibility")
    def roster_settings(gid):
        manage(gid)
        with connect() as db:
            write_owner(db,gid,"roster.settings")
            db.execute("INSERT INTO ginvite_visibility VALUES (?,?) ON CONFLICT(guild_id) DO UPDATE SET visible=excluded.visible",(gid,int("visible" in request.form and request.form.get("delete")!="1")))
            if request.form.get("delete")=="1":
                db.execute("DELETE FROM ginvite_rosters WHERE guild_id=?",(gid,))
                db.execute("UPDATE snapshots SET payload=json_remove(payload,'$.guildMembers') WHERE (realm,guild)=(SELECT realm,name FROM guilds WHERE id=?)",(gid,))
        return redirect(url_for("portal.settings",gid=gid))
    @bp.get("/guild/<gid>/month")
    def month_page(gid):
        obj=guild(gid)
        if not can_view(obj):abort(404)
        today=dt.datetime.now(ZoneInfo(obj["timezone"])).date()
        try:
            month=dt.date.fromisoformat(request.args.get("month",today.strftime("%Y-%m"))+"-01")
            if not 1901<=month.year<=9998:raise ValueError()
        except ValueError:abort(400)
        data=snapshot(obj,owner(obj))
        by_day={}
        for e in data["events"]:
            by_day.setdefault(e["startTime"][:10],[]).append(e)
        weeks=[[dict(date=d,events=by_day.get(d.isoformat(),[])) for d in week] for week in calendar.Calendar(firstweekday=0).monthdatescalendar(month.year,month.month)]
        previous=(month-dt.timedelta(days=1)).strftime("%Y-%m")
        following=(month+dt.timedelta(days=32)).replace(day=1).strftime("%Y-%m")
        labels=["Januar","Februar","März","April","Mai","Juni","Juli","August","September","Oktober","November","Dezember"]
        return render_template("portal.html",view="month",guild=obj,month=month,month_label=labels[month.month-1]+" "+str(month.year),weeks=weeks,today=today,previous=previous,following=following,manage=owner(obj))
    @bp.get("/guild/<gid>")
    def guild_page(gid):
        obj=guild(gid)
        if not can_view(obj): abort(404)
        return render_template("portal.html",view="guild",guild=obj,data=snapshot(obj,owner(obj)),manage=owner(obj),personal=False,show_roster=bool(owner(obj) or roster_visible(obj)),show_recipes=bool(owner(obj) or recipes_visible(obj)))
    @bp.route("/guild/<gid>/settings",methods=["GET","POST"])
    def settings(gid):
        obj=manage(gid)
        if request.method=="POST":
            visibility=request.form.get("visibility","private")
            timezone=request.form.get("timezone","Europe/Berlin")
            if visibility not in ("public","unlisted","private"): abort(400)
            try: ZoneInfo(timezone)
            except (ZoneInfoNotFoundError,ValueError): abort(400,"Ungültige Zeitzone.")
            flags=[int(k in request.form) for k in ("description","names","counts","classes","statuses","levels","history","calendar")]
            with connect() as db:
                write_owner(db,gid,"guild.settings")
                db.execute("INSERT INTO raid_role_visibility VALUES (?,?) ON CONFLICT(guild_id) DO UPDATE SET visible=excluded.visible",(gid,int("raidroles" in request.form)))
                db.execute("UPDATE guilds SET visibility=?,timezone=?,description=?,names=?,counts=?,classes=?,statuses=?,levels=?,history=?,calendar=? WHERE id=?",(visibility,timezone,*flags,gid))
            flash("Einstellungen gespeichert.")
            return redirect(url_for("portal.settings",gid=gid))
        return render_template("portal.html",view="settings",guild=obj,data=snapshot(obj,True),roster_visible=roster_visible(obj),recipes_visible=recipes_visible(obj),raid_roles_visible=raid_roles_visible(obj),discord_config=one("SELECT * FROM discord_config WHERE guild_id=?",(gid,)),module_flags=[(key,label[0],module_visible(obj,key)) for key,label in MODULES.items()],keys=rows("SELECT id,kind,label,created,used,revoked FROM guild_keys WHERE guild_id=? ORDER BY id DESC",(gid,)))
    @bp.post("/guild/<gid>/keys")
    def create_key(gid):
        obj=manage(gid)
        if not obj["approved"]: abort(403)
        kind=request.form.get("kind")
        if kind not in ("upload","viewer","calendar"): abort(400)
        label=request.form.get("label","").strip()[:80] or kind
        token={"upload":"gsu_","viewer":"gsv_","calendar":"gsc_"}[kind]+secrets.token_urlsafe(32)
        with connect() as db:
            current=write_owner(db,gid,"key.create")
            if not current["approved"]:abort(403)
            if db.execute("SELECT count(*) FROM guild_keys WHERE guild_id=? AND revoked=0",(gid,)).fetchone()[0]>=100:abort(429,"Zu viele aktive Schlüssel.")
            db.execute("INSERT INTO guild_keys(guild_id,digest,kind,label,created) VALUES (?,?,?,?,?)",(gid,digest(token),kind,label,int(time.time())))
        return render_template("portal.html",view="key",guild=obj,token=token,kind=kind)
    @bp.post("/guild/<gid>/keys/<int:kid>/revoke")
    def revoke(gid,kid):
        manage(gid)
        with connect() as db:
            write_owner(db,gid,"key.revoke")
            db.execute("UPDATE guild_keys SET revoked=1 WHERE guild_id=? AND id=?",(gid,kid))
        return redirect(url_for("portal.settings",gid=gid))
    @bp.post("/join")
    def join():
        require_login()
        rate("join:"+str(g.user["id"]),20,900)
        k=key_for(request.form.get("key",""),"viewer")
        if not k: abort(403)
        with connect() as db:
            current=write_user(db)
            if not db.execute("SELECT 1 FROM guild_keys k JOIN guilds g ON g.id=k.guild_id WHERE k.id=? AND k.revoked=0 AND k.kind='viewer' AND g.approved=1",(k["id"],)).fetchone():abort(403)
            db.execute("INSERT INTO members VALUES (?,?,?) ON CONFLICT(guild_id,user_id) DO UPDATE SET key_id=excluded.key_id",(k["guild_id"],g.user["id"],k["id"]))
            db.execute("UPDATE guild_keys SET used=? WHERE id=?",(int(time.time()),k["id"]))
        return redirect(url_for("portal.guild_page",gid=k["guild_id"]))
    @bp.post("/guild/<gid>/event-visibility")
    def event_visibility(gid):
        obj=manage(gid)
        eid=request.form.get("event_id","")
        if eid not in {e["id"] for e in snapshot(obj,True)["events"]}: abort(404)
        with connect() as db:
            write_owner(db,gid,"event.visibility")
            if request.form.get("hidden")=="1":
                db.execute("INSERT OR IGNORE INTO hidden_events VALUES (?,?)",(gid,eid))
            else: db.execute("DELETE FROM hidden_events WHERE guild_id=? AND event_id=?",(gid,eid))
        return redirect(url_for("portal.settings",gid=gid))

    def bearer():
        auth=request.headers.get("Authorization","")
        rate("api-ip:"+str(request.remote_addr),600,60)
        if not auth.startswith("Bearer "): abort(401)
        k=key_for(auth[7:],"upload")
        if not k: abort(401)
        rate("api-key:"+str(k["id"]),60,60)
        if request.method=="POST":
            rate("upload-key:"+str(k["id"]),12,60)
            rate("upload-guild:"+k["guild_id"],60,60)
            with connect() as db:
                db.execute("BEGIN IMMEDIATE")
                charge(db,k["guild_id"],request.content_length or app.config["MAX_CONTENT_LENGTH"],app.config["GUILD_DAILY_UPLOAD_LIMIT"])
        return k
    @bp.get("/api/v1/sync/status")
    def sync_status():
        k=bearer()
        return jsonify(guild=k["name"],realm=k["realm"],guildId=k["guild_id"],**realm_parts(k["realm"]))
    @bp.post("/api/v1/sync/ginvite")
    def upload_ginvite():
        k=bearer()
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or data.get("schemaVersion")!=1: abort(400)
        if not all(isinstance(data.get(x),str) for x in ("guild","realm")): abort(400)
        if (data["guild"].casefold(),data["realm"].casefold())!=(k["name"].casefold(),k["realm"].casefold()): abort(403)
        stamp=data.get("exportedAt")
        chars=data.get("characters")
        if type(stamp) is not int or not 0<stamp<=time.time()+86400 or not isinstance(chars,list) or not 0<len(chars)<=5000: abort(400)
        clean=[]; names=set()
        for p in chars:
            if not isinstance(p,dict): abort(400)
            name=p.get("name"); level=p.get("level"); role=p.get("role",""); spec=p.get("specialization","")
            if not isinstance(name,str) or not name.strip() or len(name)>200 or any(ord(ch)<32 for ch in name) or name.casefold() in names: abort(400)
            if level is not None and (type(level) is not int or not 1<=level<=100): abort(400)
            if not isinstance(role,str) or len(role)>3 or any(ch not in "THD" for ch in role): abort(400)
            if not isinstance(spec,str) or len(spec)>100 or any(ord(ch)<32 for ch in spec): abort(400)
            names.add(name.casefold())
            person=dict(name=name,level=level,role=role,specialization=spec)
            if "main" in p:
                main=p["main"]
                if not isinstance(main,str) or len(main)>200 or any(ord(ch)<32 for ch in main):abort(400)
                person["main"]=main if main.casefold()!=name.casefold() else ""
            if "classToken" in p:
                token=p["classToken"]
                if not isinstance(token,str) or token.upper() not in CLASSES|{""}:abort(400)
                person["classToken"]=token.upper()
            clean.append(person)
        try:
            crafters=clean_crafters(data.get("crafters",[]))
            views=clean_views(data.get("guildViews"))
        except ValueError as exc:
            return jsonify(error=str(exc)),400
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM guild_keys WHERE id=? AND revoked=0",(k["id"],)).fetchone(): abort(401)
            current=db.execute("SELECT realm,name FROM guilds WHERE id=? AND approved=1",(k["guild_id"],)).fetchone()
            if not current or (data["realm"].casefold(),data["guild"].casefold())!=(current[0].casefold(),current[1].casefold()):abort(403)
            previous=db.execute("SELECT exported,payload FROM ginvite_rosters WHERE guild_id=?",(k["guild_id"],)).fetchone()
            upgrade=False
            if previous:
                old={p["name"].casefold():p for p in json.loads(previous[1])}
                if stamp==previous[0]:
                    # Same saved file after upgrading the client: add missing metadata only.
                    merged=list(old.values())
                    for p in clean:
                        prior=old.get(p["name"].casefold())
                        if prior:
                            for field in ("main","classToken"):
                                if field in p and field not in prior:
                                    prior[field]=p[field]
                                    upgrade=True
                    if upgrade: clean=merged
                elif stamp>previous[0]:
                    for p in clean:
                        prior=old.get(p["name"].casefold(),{})
                        for field in ("main","classToken"):
                            if field in prior and (field not in p or field=="classToken" and not p[field]): p[field]=prior[field]
            cur=db.execute("INSERT INTO ginvite_rosters VALUES (?,?,?) ON CONFLICT(guild_id) DO UPDATE SET exported=excluded.exported,payload=excluded.payload WHERE excluded.exported>ginvite_rosters.exported OR (excluded.exported=ginvite_rosters.exported AND ?)",(k["guild_id"],stamp,json.dumps(clean,ensure_ascii=False),int(upgrade)))
            db.execute("UPDATE guild_keys SET used=? WHERE id=?",(int(time.time()),k["id"]))
            updated_crafters=0
            for crafter in crafters:
                updated_crafters+=db.execute("INSERT INTO ginvite_crafters VALUES (?,?,?,?) ON CONFLICT(guild_id,character_key) DO UPDATE SET updated=excluded.updated,payload=excluded.payload WHERE excluded.updated>ginvite_crafters.updated",(k["guild_id"],crafter["name"].casefold(),crafter["updatedAt"],json.dumps(crafter,ensure_ascii=False))).rowcount
            updated_views=0
            for module,entries in views.items():
                updated_views+=db.execute("INSERT INTO guild_view_data VALUES (?,?,?,?) ON CONFLICT(guild_id,module) DO UPDATE SET exported=excluded.exported,payload=excluded.payload WHERE excluded.exported>guild_view_data.exported",(k["guild_id"],module,stamp,json.dumps(entries,ensure_ascii=False))).rowcount
            quota(db,k["guild_id"],app.config["GUILD_STORAGE_LIMIT"])
        return jsonify(accepted=cur.rowcount>0 or updated_crafters>0 or updated_views>0,characters=len(clean),crafters=len(crafters),updatedCrafters=updated_crafters,updatedViews=updated_views)
    @bp.post("/api/v1/sync/calendar")
    def upload():
        k=bearer()
        data=request.get_json(silent=True)
        if not valid(data): return jsonify(error="Invalid schema v1 snapshot"),400
        # Bind writes to the registered guild, never to client-controlled names.
        data={key:data[key] for key in ("schemaVersion","guild","realm","region","ruleset","faction","exportedAt","events","guildMembers") if key in data}
        data["events"]=[{key:e[key] for key in ("id","title","startTime","description","eventType","inviteStatus","participantsComplete","participants") if key in e} for e in data["events"]]
        for e in data["events"]:
            if "participants" in e:e["participants"]=[{key:p[key] for key in ("name","class","className","status","level") if key in p} for p in e["participants"]]
        incoming=realm_identity(data.get("region"),data.get("ruleset"),data.get("faction"))
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            bound=db.execute("SELECT g.realm,g.name FROM guild_keys k JOIN guilds g ON g.id=k.guild_id WHERE k.id=? AND k.revoked=0 AND g.approved=1",(k["id"],)).fetchone()
            if not bound:abort(401)
            storage_realm,name=bound
            if data["guild"].casefold()!=name.casefold():abort(403)
            if realm_parts(storage_realm)["ruleset"]:
                if incoming!=storage_realm or data["realm"] not in ("Forever",storage_realm):abort(403,"Regelwerk, Region oder Fraktion stimmt nicht mit der Gilde überein.")
            elif data["realm"].casefold()!=storage_realm.casefold():abort(403)
            old=db.execute("SELECT exported,payload FROM snapshots WHERE realm=? AND guild=?",(storage_realm,name)).fetchone()
            if storage_realm=="Forever" and incoming and (not old or data["exportedAt"]>=old[0]):
                conflict=db.execute("SELECT id FROM guilds WHERE realm=? AND name=? AND id<>?",(incoming,name,k["guild_id"])).fetchone()
                orphan=db.execute("SELECT 1 FROM snapshots WHERE realm=? AND guild=?",(incoming,name)).fetchone()
                if conflict or orphan:abort(409,"Gilde mit dieser Realm-Identität existiert bereits.")
                db.execute("UPDATE guilds SET realm=? WHERE id=?",(incoming,k["guild_id"]))
                if old:
                    previous=json.loads(old[1])
                    previous["realm"]=incoming
                    previous.update(realm_parts(incoming))
                    db.execute("UPDATE snapshots SET realm=?,payload=? WHERE realm=? AND guild=?",(incoming,json.dumps(previous,ensure_ascii=False),storage_realm,name))
                storage_realm=incoming
            data["guild"],data["realm"]=name,storage_realm
            if realm_parts(storage_realm)["ruleset"]:data.update(realm_parts(storage_realm))
            if old and data["exportedAt"]<=old[0]:
                return jsonify(accepted=False,events=len(data["events"]),reason="stale",realm=storage_realm,**realm_parts(storage_realm))
            if "guildMembers" in data:
                data["guildMembers"]=[{key:p[key] for key in ("name","level","classToken")} for p in data["guildMembers"]]
            if old:
                old_data=json.loads(old[1])
                # Keep previously observed class metadata when a client cannot read the roster.
                previous_members={p["name"].casefold():p for p in old_data.get("guildMembers",[])}
                previous_members.update({p["name"].casefold():p for p in data.get("guildMembers",[])})
                if previous_members:data["guildMembers"]=list(previous_members.values())[:5000]
                by_id={e["id"]:e for e in old_data["events"]}
                for e in data["events"]:
                    previous=by_id.get(e["id"],{})
                    if not e.get("participantsComplete") and previous.get("participantsComplete"):
                        e["participants"]=previous["participants"]
                        e["participantsComplete"]=True
                        e["participantsStale"]=True
            db.execute("INSERT INTO snapshots VALUES (?,?,?,?) ON CONFLICT(realm,guild) DO UPDATE SET exported=excluded.exported,payload=excluded.payload",(storage_realm,name,data["exportedAt"],json.dumps(data,ensure_ascii=False)))
            db.execute("UPDATE guild_keys SET used=? WHERE id=?",(int(time.time()),k["id"]))
            quota(db,k["guild_id"],app.config["GUILD_STORAGE_LIMIT"])
        return jsonify(accepted=True,events=len(data["events"]),realm=storage_realm,**realm_parts(storage_realm))
    @bp.get("/api/v1/events")
    def api_events():
        return jsonify(snapshots=[snapshot(obj,owner(obj)) for obj in rows("SELECT * FROM guilds WHERE approved=1 AND visibility='public' ORDER BY name")])
    @bp.get("/api/v1/guilds/<gid>/events")
    def api_guild(gid):
        obj=guild(gid)
        if not can_view(obj): abort(404)
        return jsonify(snapshot(obj,owner(obj)))

    def escape_ics(s):
        return str(s).replace("\\","\\\\").replace("\r\n","\\n").replace("\n","\\n").replace("\r","\\n").replace(";","\\;").replace(",","\\,")
    def fold(line):
        lines=[]; part=""
        for ch in line:
            if len((part+ch).encode("utf-8"))>75:
                lines.append(part); part=" "
            part+=ch
        lines.append(part)
        return "\r\n".join(lines)
    def feed(obj, character=None):
        if not obj["approved"] or not obj["calendar"]: abort(404)
        data=snapshot(obj,False)
        tz=ZoneInfo(obj["timezone"])
        stamp=dt.datetime.fromtimestamp(data["exportedAt"],dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        lines=["BEGIN:VCALENDAR","VERSION:2.0","PRODID:-//Guildsync//WoW Guild Calendar//DE","CALSCALE:GREGORIAN","X-WR-CALNAME:"+escape_ics(obj["name"])]
        for e in data["events"]:
            if character is not None and not any(p.get("name","").casefold()==character.casefold() and p.get("status") in (1,3,6) for p in e.get("participants",[])): continue
            uid=hashlib.sha256((obj["id"]+":"+e["id"]).encode()).hexdigest()+"@guildsync"
            start=dt.datetime.fromisoformat(e["startTime"]).replace(tzinfo=tz).astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            lines+=["BEGIN:VEVENT","UID:"+uid,"DTSTAMP:"+stamp,"LAST-MODIFIED:"+stamp,"DTSTART:"+start,"SUMMARY:"+escape_ics(e["title"])]
            if e.get("description"): lines.append("DESCRIPTION:"+escape_ics(e["description"]))
            lines.append("END:VEVENT")
        lines.append("END:VCALENDAR")
        return Response("\r\n".join(fold(line) for line in lines)+"\r\n",mimetype="text/calendar",headers={"Content-Disposition":"inline; filename=guildsync.ics"})
    @bp.get("/guild/<gid>/calendar.ics")
    def public_feed(gid):
        obj=guild(gid)
        if obj["visibility"] not in ("public","unlisted"): abort(404)
        return feed(obj)
    @bp.get("/calendar/<token>.ics")
    def private_feed(token):
        k=key_for(token,"calendar")
        if not k: abort(404)
        return feed(guild(k["guild_id"]))
    def personal_allowed(obj,uid):
        if not obj["approved"] or not obj["calendar"] or not obj["names"] or not obj["statuses"]: return False
        return obj["visibility"] in ("public","unlisted") or obj["owner"]==uid or bool(one("SELECT 1 FROM members m JOIN guild_keys k ON m.key_id=k.id WHERE m.guild_id=? AND m.user_id=? AND k.revoked=0 AND k.kind='viewer'",(obj["id"],uid)))
    @bp.post("/guild/<gid>/personal-calendar")
    def personal_create(gid):
        require_login()
        obj=guild(gid)
        if not personal_allowed(obj,g.user["id"]): abort(404)
        rate("personal:"+str(g.user["id"]),20,3600)
        character=request.form.get("character","").strip()
        names={p["name"].casefold() for e in snapshot(obj,False)["events"] for p in e.get("participants",[])}
        if not character or len(character)>200 or character.casefold() not in names: abort(400,"Charakter nicht in sichtbaren Teilnehmerlisten.")
        token="gsp_"+secrets.token_urlsafe(32)
        with connect() as db:
            current=write_user(db)
            obj=db.execute("SELECT * FROM guilds WHERE id=?",(gid,)).fetchone()
            if not obj or not obj["approved"] or not obj["calendar"] or not obj["names"] or not obj["statuses"]:abort(404)
            if obj["visibility"]=="private" and obj["owner"]!=current["id"] and not db.execute("SELECT 1 FROM members m JOIN guild_keys k ON k.id=m.key_id WHERE m.guild_id=? AND m.user_id=? AND k.revoked=0 AND k.kind='viewer'",(gid,current["id"])).fetchone():abort(404)
            if db.execute("SELECT count(*) FROM personal_feeds WHERE user_id=?",(current["id"],)).fetchone()[0]>=100:abort(429)
            db.execute("INSERT INTO personal_feeds VALUES (?,?,?,?,?)",(digest(token),gid,g.user["id"],character,int(time.time())))
        return render_template("portal.html",view="key",guild=obj,token=token,kind="personal")
    @bp.get("/personal-calendar/<token>.ics")
    def personal_feed(token):
        if len(token)>160: abort(404)
        row=one("SELECT * FROM personal_feeds WHERE digest=?",(digest(token),))
        if not row: abort(404)
        obj=guild(row["guild_id"])
        if not personal_allowed(obj,row["user_id"]): abort(404)
        return feed(obj,row["character"])
    @bp.post("/account/revoke-calendar")
    def personal_revoke():
        require_login()
        with connect() as db:
            write_user(db)
            db.execute("DELETE FROM personal_feeds WHERE digest=? AND user_id=?",(request.form.get("id",""),g.user["id"]))
        return redirect(url_for("portal.account"))
    app.jinja_env.filters['role_labels']=role_labels
    install_assets(app,connect)
    app.register_blueprint(bp)
    def create_setup_token():
        token=secrets.token_urlsafe(32)
        with connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM users WHERE admin=1").fetchone(): raise SystemExit("Admin already exists.")
            db.execute("INSERT INTO portal_config VALUES ('setup_token',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",(digest(token),))
        print("One-time setup code:",token)
    return create_setup_token
