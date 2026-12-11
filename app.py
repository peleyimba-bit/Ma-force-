import os
import io
import csv
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (
    Flask, render_template, request, redirect, url_for, session,
    flash, abort, send_file, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("DATABASE_PATH", BASE_DIR / "ma_force.db"))
UPLOAD_DIR = Path(os.environ.get("UPLOAD_FOLDER", BASE_DIR / "uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "jpeg", "webp"}
MAX_UPLOAD_BYTES = 8 * 1024 * 1024

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "CHANGE-ME-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            phone TEXT DEFAULT '',
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin','coordinator','agent')),
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS communes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );
        CREATE TABLE IF NOT EXISTS quartiers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            commune_id INTEGER NOT NULL REFERENCES communes(id),
            name TEXT NOT NULL,
            UNIQUE(commune_id, name)
        );
        CREATE TABLE IF NOT EXISTS donors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT DEFAULT '',
            email TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS beneficiaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            phone TEXT DEFAULT '',
            commune_id INTEGER REFERENCES communes(id),
            quartier_id INTEGER REFERENCES quartiers(id),
            address TEXT DEFAULT '',
            household_size INTEGER DEFAULT 1,
            notes TEXT DEFAULT '',
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS families (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            family_name TEXT NOT NULL,
            head_name TEXT NOT NULL,
            phone TEXT DEFAULT '',
            commune_id INTEGER REFERENCES communes(id),
            quartier_id INTEGER REFERENCES quartiers(id),
            address TEXT DEFAULT '',
            member_count INTEGER DEFAULT 1,
            social_notes TEXT DEFAULT '',
            created_by INTEGER REFERENCES users(id),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            reference TEXT NOT NULL UNIQUE,
            donor_id INTEGER REFERENCES donors(id),
            beneficiary_id INTEGER REFERENCES beneficiaries(id),
            family_id INTEGER REFERENCES families(id),
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            amount REAL DEFAULT 0,
            currency TEXT NOT NULL DEFAULT 'USD',
            donation_date TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'En attente'
                CHECK(status IN ('En attente','Validé','Rejeté')),
            proof_filename TEXT DEFAULT '',
            proof_original_name TEXT DEFAULT '',
            created_by INTEGER REFERENCES users(id),
            validated_by INTEGER REFERENCES users(id),
            validation_note TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(id),
            action TEXT NOT NULL,
            details TEXT DEFAULT '',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        """)
        for name in ("Kalundu", "Mulongwe", "Kavimvira"):
            con.execute("INSERT OR IGNORE INTO communes(name) VALUES(?)", (name,))

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]

@app.context_processor
def inject_globals():
    return {"csrf_token": csrf_token, "current_user": get_user(), "app_name": "MA FORCE @ 2028"}

@app.before_request
def protect_post():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        if not sent or not secrets.compare_digest(sent, session.get("_csrf", "")):
            abort(400, "Jeton de sécurité invalide. Recharge la page puis réessaie.")

@app.errorhandler(413)
def too_large(_):
    flash("Fichier trop volumineux. La limite est de 8 Mo.", "danger")
    return redirect(request.referrer or url_for("dashboard"))

def get_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with db() as con:
        row = con.execute("SELECT id,full_name,email,role,active FROM users WHERE id=?", (uid,)).fetchone()
        if row and row["active"]:
            return row
    session.clear()
    return None

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not get_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            user = get_user()
            if user["role"] not in roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

def log_action(action, details=""):
    user = get_user()
    with db() as con:
        con.execute("INSERT INTO audit_log(user_id,action,details) VALUES(?,?,?)",
                    (user["id"] if user else None, action, details[:500]))

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def make_reference():
    stamp = datetime.now().strftime("%Y%m%d")
    with db() as con:
        count = con.execute("SELECT COUNT(*) FROM donations WHERE date(created_at)=date('now')").fetchone()[0] + 1
    return f"DON-{stamp}-{count:04d}"

@app.route("/")
def index():
    return redirect(url_for("dashboard") if get_user() else url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not name or not email or not password:
            flash("Nom, e-mail et mot de passe sont obligatoires.", "danger")
        elif password != confirm:
            flash("Les mots de passe ne correspondent pas.", "danger")
        elif len(password) < 8:
            flash("Le mot de passe doit contenir au moins 8 caractères.", "danger")
        else:
            try:
                with db() as con:
                    con.execute("""INSERT INTO users(full_name,email,phone,password_hash,role)
                                   VALUES(?,?,?,?, 'agent')""",
                                (name, email, phone, generate_password_hash(password)))
                flash("Compte Agent créé. Connecte-toi.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Cette adresse e-mail est déjà utilisée.", "danger")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE email=? COLLATE NOCASE AND active=1",
                               (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            flash("Connexion réussie.", "success")
            return redirect(url_for("dashboard"))
        flash("Adresse e-mail ou mot de passe incorrect.", "danger")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/setup", methods=["GET", "POST"])
def setup():
    with db() as con:
        exists = con.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone()
    if exists:
        return redirect(url_for("login"))
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not name or not email or len(password) < 8 or password != confirm:
            flash("Vérifie les champs et utilise un mot de passe d'au moins 8 caractères.", "danger")
        else:
            with db() as con:
                con.execute("""INSERT INTO users(full_name,email,password_hash,role)
                               VALUES(?,?,?,'admin')""",
                            (name, email, generate_password_hash(password)))
            flash("Premier administrateur créé. Connecte-toi.", "success")
            return redirect(url_for("login"))
    return render_template("setup.html")

@app.route("/dashboard")
@login_required
def dashboard():
    with db() as con:
        stats = {
            "communes": con.execute("SELECT COUNT(*) FROM communes").fetchone()[0],
            "agents": con.execute("SELECT COUNT(*) FROM users WHERE role='agent' AND active=1").fetchone()[0],
            "families": con.execute("SELECT COUNT(*) FROM families").fetchone()[0],
            "beneficiaries": con.execute("SELECT COUNT(*) FROM beneficiaries").fetchone()[0],
            "donors": con.execute("SELECT COUNT(*) FROM donors").fetchone()[0],
            "donations": con.execute("SELECT COUNT(*) FROM donations").fetchone()[0],
            "pending": con.execute("SELECT COUNT(*) FROM donations WHERE status='En attente'").fetchone()[0],
            "validated": con.execute("SELECT COUNT(*) FROM donations WHERE status='Validé'").fetchone()[0],
            "total_amount": con.execute("SELECT COALESCE(SUM(amount),0) FROM donations WHERE status='Validé'").fetchone()[0],
        }
        recent = con.execute("""SELECT d.*, COALESCE(b.full_name, f.head_name, 'Non attribué') AS recipient
                                FROM donations d
                                LEFT JOIN beneficiaries b ON b.id=d.beneficiary_id
                                LEFT JOIN families f ON f.id=d.family_id
                                ORDER BY d.id DESC LIMIT 8""").fetchall()
    return render_template("dashboard.html", stats=stats, recent=recent)

def list_locations():
    with db() as con:
        communes = con.execute("SELECT * FROM communes ORDER BY name").fetchall()
        quartiers = con.execute("""SELECT q.*,c.name AS commune_name FROM quartiers q
                                   JOIN communes c ON c.id=q.commune_id ORDER BY c.name,q.name""").fetchall()
    return communes, quartiers

@app.route("/communes", methods=["GET", "POST"])
@roles_required("admin", "coordinator")
def communes():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if name:
            try:
                with db() as con:
                    con.execute("INSERT INTO communes(name) VALUES(?)", (name,))
                log_action("Ajout commune", name)
                flash("Commune ajoutée.", "success")
            except sqlite3.IntegrityError:
                flash("Cette commune existe déjà.", "danger")
        return redirect(url_for("communes"))
    with db() as con:
        items = con.execute("SELECT * FROM communes ORDER BY name").fetchall()
    return render_template("communes.html", items=items)

@app.route("/quartiers", methods=["GET", "POST"])
@roles_required("admin", "coordinator")
def quartiers():
    if request.method == "POST":
        commune_id = request.form.get("commune_id", type=int)
        name = request.form.get("name", "").strip()
        if commune_id and name:
            try:
                with db() as con:
                    con.execute("INSERT INTO quartiers(commune_id,name) VALUES(?,?)", (commune_id,name))
                log_action("Ajout quartier", name)
                flash("Quartier ajouté.", "success")
            except sqlite3.IntegrityError:
                flash("Ce quartier existe déjà dans cette commune.", "danger")
        return redirect(url_for("quartiers"))
    communes, _ = list_locations()
    with db() as con:
        items = con.execute("""SELECT q.*,c.name commune_name FROM quartiers q
                               JOIN communes c ON c.id=q.commune_id ORDER BY c.name,q.name""").fetchall()
    return render_template("quartiers.html", communes=communes, items=items)

@app.route("/users", methods=["GET", "POST"])
@roles_required("admin")
def users():
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "agent")
        if role not in ("admin", "coordinator", "agent"):
            abort(400)
        if not name or not email or len(password) < 8:
            flash("Tous les champs obligatoires doivent être valides (mot de passe : 8 caractères minimum).", "danger")
        else:
            try:
                with db() as con:
                    con.execute("""INSERT INTO users(full_name,email,phone,password_hash,role)
                                   VALUES(?,?,?,?,?)""",
                                (name,email,phone,generate_password_hash(password),role))
                log_action("Création utilisateur", f"{email} ({role})")
                flash("Compte créé.", "success")
            except sqlite3.IntegrityError:
                flash("Cette adresse e-mail est déjà utilisée.", "danger")
        return redirect(url_for("users"))
    with db() as con:
        items = con.execute("SELECT id,full_name,email,phone,role,active,created_at FROM users ORDER BY id DESC").fetchall()
    return render_template("users.html", items=items)

@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_user(user_id):
    if user_id == get_user()["id"]:
        flash("Tu ne peux pas suspendre ton propre compte.", "danger")
    else:
        with db() as con:
            con.execute("UPDATE users SET active=CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?", (user_id,))
        log_action("Changement statut utilisateur", str(user_id))
        flash("Statut du compte modifié.", "success")
    return redirect(url_for("users"))

@app.route("/donors", methods=["GET", "POST"])
@login_required
def donors():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Le nom du donateur est obligatoire.", "danger")
        else:
            with db() as con:
                con.execute("INSERT INTO donors(name,phone,email,notes,created_by) VALUES(?,?,?,?,?)",
                            (name,request.form.get("phone",""),request.form.get("email",""),
                             request.form.get("notes",""),get_user()["id"]))
            log_action("Ajout donateur", name)
            flash("Donateur enregistré.", "success")
        return redirect(url_for("donors"))
    with db() as con:
        items = con.execute("SELECT * FROM donors ORDER BY id DESC").fetchall()
    return render_template("donors.html", items=items)

@app.route("/beneficiaries", methods=["GET", "POST"])
@login_required
def beneficiaries():
    communes, quartiers = list_locations()
    if request.method == "POST":
        name = request.form.get("full_name", "").strip()
        if not name:
            flash("Le nom du bénéficiaire est obligatoire.", "danger")
        else:
            with db() as con:
                con.execute("""INSERT INTO beneficiaries(full_name,phone,commune_id,quartier_id,address,
                               household_size,notes,created_by) VALUES(?,?,?,?,?,?,?,?)""",
                            (name,request.form.get("phone",""),request.form.get("commune_id") or None,
                             request.form.get("quartier_id") or None,request.form.get("address",""),
                             request.form.get("household_size",1,type=int),request.form.get("notes",""),
                             get_user()["id"]))
            log_action("Ajout bénéficiaire", name)
            flash("Bénéficiaire enregistré.", "success")
        return redirect(url_for("beneficiaries"))
    with db() as con:
        items = con.execute("""SELECT b.*,c.name commune_name,q.name quartier_name FROM beneficiaries b
                               LEFT JOIN communes c ON c.id=b.commune_id
                               LEFT JOIN quartiers q ON q.id=b.quartier_id ORDER BY b.id DESC""").fetchall()
    return render_template("beneficiaries.html", items=items, communes=communes, quartiers=quartiers)

@app.route("/families", methods=["GET", "POST"])
@login_required
def families():
    communes, quartiers = list_locations()
    if request.method == "POST":
        family_name = request.form.get("family_name","").strip()
        head = request.form.get("head_name","").strip()
        if not family_name or not head:
            flash("Le nom de famille et le chef de famille sont obligatoires.", "danger")
        else:
            with db() as con:
                con.execute("""INSERT INTO families(family_name,head_name,phone,commune_id,quartier_id,
                               address,member_count,social_notes,created_by) VALUES(?,?,?,?,?,?,?,?,?)""",
                            (family_name,head,request.form.get("phone",""),
                             request.form.get("commune_id") or None,request.form.get("quartier_id") or None,
                             request.form.get("address",""),request.form.get("member_count",1,type=int),
                             request.form.get("social_notes",""),get_user()["id"]))
            log_action("Ajout famille", family_name)
            flash("Famille enregistrée.", "success")
        return redirect(url_for("families"))
    with db() as con:
        items = con.execute("""SELECT f.*,c.name commune_name,q.name quartier_name FROM families f
                               LEFT JOIN communes c ON c.id=f.commune_id
                               LEFT JOIN quartiers q ON q.id=f.quartier_id ORDER BY f.id DESC""").fetchall()
    return render_template("families.html", items=items, communes=communes, quartiers=quartiers)

@app.route("/donations", methods=["GET", "POST"])
@login_required
def donations():
    if request.method == "POST":
        category = request.form.get("category","").strip()
        donation_date = request.form.get("donation_date","").strip()
        donor_id = request.form.get("donor_id") or None
        beneficiary_id = request.form.get("beneficiary_id") or None
        family_id = request.form.get("family_id") or None
        amount = request.form.get("amount", "0").replace(",", ".")
        try:
            amount_value = float(amount or 0)
            if amount_value < 0:
                raise ValueError()
        except ValueError:
            flash("Le montant doit être un nombre positif ou nul.", "danger")
            return redirect(url_for("donations"))
        if not category or not donation_date or not (beneficiary_id or family_id):
            flash("Catégorie, date et bénéficiaire ou famille sont obligatoires.", "danger")
            return redirect(url_for("donations"))
        proof = request.files.get("proof")
        saved_name, original = "", ""
        if proof and proof.filename:
            original = secure_filename(proof.filename)
            if not allowed_file(original):
                flash("Preuve non acceptée. Formats : PDF, PNG, JPG, WEBP.", "danger")
                return redirect(url_for("donations"))
            saved_name = secrets.token_hex(16) + "." + original.rsplit(".",1)[1].lower()
            proof.save(UPLOAD_DIR / saved_name)
        reference = make_reference()
        with db() as con:
            con.execute("""INSERT INTO donations(reference,donor_id,beneficiary_id,family_id,category,
                           description,amount,currency,donation_date,proof_filename,proof_original_name,created_by)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (reference, donor_id, beneficiary_id, family_id, category,
                         request.form.get("description",""), amount_value,
                         request.form.get("currency","USD"), donation_date, saved_name, original,
                         get_user()["id"]))
        log_action("Enregistrement don", reference)
        flash(f"Don enregistré : {reference}. Il est en attente de validation.", "success")
        return redirect(url_for("donations"))
    with db() as con:
        donors = con.execute("SELECT id,name FROM donors ORDER BY name").fetchall()
        beneficiaries = con.execute("SELECT id,full_name FROM beneficiaries ORDER BY full_name").fetchall()
        families = con.execute("SELECT id,family_name,head_name FROM families ORDER BY family_name").fetchall()
        items = con.execute("""SELECT d.*,dn.name donor_name,b.full_name beneficiary_name,
                               f.family_name FROM donations d LEFT JOIN donors dn ON dn.id=d.donor_id
                               LEFT JOIN beneficiaries b ON b.id=d.beneficiary_id
                               LEFT JOIN families f ON f.id=d.family_id ORDER BY d.id DESC""").fetchall()
    return render_template("donations.html", donors=donors, beneficiaries=beneficiaries,
                           families=families, items=items, today=datetime.now().strftime("%Y-%m-%d"))

@app.route("/proof/<int:donation_id>")
@login_required
def proof(donation_id):
    with db() as con:
        row = con.execute("SELECT proof_filename,proof_original_name FROM donations WHERE id=?",
                          (donation_id,)).fetchone()
    if not row or not row["proof_filename"]:
        abort(404)
    return send_from_directory(UPLOAD_DIR, row["proof_filename"], as_attachment=True,
                               download_name=row["proof_original_name"] or "preuve")

@app.route("/validations")
@roles_required("admin", "coordinator")
def validations():
    with db() as con:
        items = con.execute("""SELECT d.*,dn.name donor_name,b.full_name beneficiary_name,f.family_name
                               FROM donations d LEFT JOIN donors dn ON dn.id=d.donor_id
                               LEFT JOIN beneficiaries b ON b.id=d.beneficiary_id
                               LEFT JOIN families f ON f.id=d.family_id
                               WHERE d.status='En attente' ORDER BY d.id DESC""").fetchall()
    return render_template("validations.html", items=items)

@app.route("/donations/<int:donation_id>/validate", methods=["POST"])
@roles_required("admin", "coordinator")
def validate_donation(donation_id):
    status = request.form.get("status")
    if status not in ("Validé","Rejeté"):
        abort(400)
    with db() as con:
        con.execute("""UPDATE donations SET status=?,validated_by=?,validation_note=?
                       WHERE id=? AND status='En attente'""",
                    (status,get_user()["id"],request.form.get("note",""),donation_id))
    log_action("Validation don", f"{donation_id}: {status}")
    flash("Décision enregistrée.", "success")
    return redirect(url_for("validations"))

@app.route("/reports")
@roles_required("admin", "coordinator")
def reports():
    with db() as con:
        by_category = con.execute("""SELECT category,COUNT(*) count,COALESCE(SUM(amount),0) total
                                     FROM donations WHERE status='Validé' GROUP BY category ORDER BY total DESC""").fetchall()
        total = con.execute("SELECT COALESCE(SUM(amount),0) FROM donations WHERE status='Validé'").fetchone()[0]
        recent = con.execute("SELECT * FROM donations ORDER BY id DESC LIMIT 30").fetchall()
    return render_template("reports.html", by_category=by_category, total=total, recent=recent)

@app.route("/export/donations.csv")
@roles_required("admin", "coordinator")
def export_donations():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Référence","Date","Catégorie","Montant","Devise","Statut","Description"])
    with db() as con:
        for r in con.execute("SELECT reference,donation_date,category,amount,currency,status,description FROM donations ORDER BY id DESC"):
            writer.writerow(list(r))
    mem = io.BytesIO(output.getvalue().encode("utf-8-sig"))
    return send_file(mem, mimetype="text/csv", as_attachment=True, download_name="rapport_dons_ma_force.csv")

@app.route("/history")
@roles_required("admin", "coordinator")
def history():
    with db() as con:
        items = con.execute("""SELECT a.*,u.full_name FROM audit_log a LEFT JOIN users u ON u.id=a.user_id
                               ORDER BY a.id DESC LIMIT 150""").fetchall()
    return render_template("history.html", items=items)

@app.route("/settings")
@roles_required("admin")
def settings():
    return render_template("settings.html")

@app.route("/health")
def health():
    return {"status":"ok", "application":"MA FORCE @ 2028"}

@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", code=403, message="Tu n'as pas l'autorisation d'accéder à cette rubrique."), 403

@app.errorhandler(404)
def not_found(_):
    return render_template("error.html", code=404, message="Cette page ou ce fichier est introuvable."), 404

init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
