import re, sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort, get_template_attribute
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "troque-esta-chave-em-producao"
DB = "petcare.db"

# Emojis por espécie e estágio de evolução
ESPECIES = {"Gato": ["🥚", "😺", "🐱", "🦁"], "Cachorro": ["🥚", "🐶", "🐕", "🐺"], "Dragão": ["🥚", "🦎", "🐉", "🐲"]}
ESTAGIOS = [("Ovo", 0), ("Filhote", 30), ("Jovem", 100), ("Adulto", 250)]  # (nome, XP mínimo)

SCHEMA = """
CREATE TABLE IF NOT EXISTS usuarios(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  nome TEXT NOT NULL, cpf TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE,
  telefone TEXT NOT NULL, senha_hash TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS bichinhos(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE,
  nome TEXT NOT NULL, especie TEXT NOT NULL,
  fome INTEGER NOT NULL DEFAULT 50, felicidade INTEGER NOT NULL DEFAULT 50,
  xp INTEGER NOT NULL DEFAULT 0, estagio INTEGER NOT NULL DEFAULT 0,
  atualizado_em TEXT NOT NULL, UNIQUE(usuario_id, nome));
CREATE TABLE IF NOT EXISTS partidas(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  bichinho_id INTEGER NOT NULL REFERENCES bichinhos(id) ON DELETE CASCADE,
  jogo TEXT NOT NULL, pontos INTEGER NOT NULL, jogado_em TEXT NOT NULL);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def fechar(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB); c.executescript(SCHEMA); c.commit(); c.close()

# ---------- Validações (Back-end) ----------
def so_digitos(v): return re.sub(r"\D", "", v or "")

def formata_cpf(c): return f"{c[:3]}.{c[3:6]}.{c[6:9]}-{c[9:]}" if len(c) == 11 else c
app.jinja_env.filters["cpf"] = formata_cpf

def cpf_valido(cpf):
    """Confere os 2 dígitos verificadores (rejeita 111.111.111-11 etc.)."""
    n = so_digitos(cpf)
    if len(n) != 11 or n == n[0] * 11: return False
    for i in (9, 10):
        soma = sum(int(n[j]) * (i + 1 - j) for j in range(i))
        if (soma * 10 % 11) % 10 != int(n[i]): return False
    return True

def senha_forte(s):
    return len(s) >= 8 and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s) and re.search(r"[\d\W_]", s)

def validar_usuario(f, uid=None, exigir_senha=True):
    nome, cpf, email, tel, senha = (f.get(k, "").strip() for k in ("nome", "cpf", "email", "telefone", "senha"))
    if not (nome and cpf and email and tel) or (exigir_senha and not senha):
        return ["Preencha todos os campos obrigatórios."]
    e = []
    if not cpf_valido(cpf): e.append("CPF inválido.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[A-Za-z]{2,}", email): e.append("E-mail inválido.")
    if not re.fullmatch(r"\(\d{2}\) \d{4,5}-\d{4}", tel): e.append("Telefone inválido. Use (41) 99999-9999.")
    if senha and not senha_forte(senha):
        e.append("Senha fraca: mínimo 8 caracteres, com maiúscula, minúscula e número/símbolo.")
    if not e and db().execute("SELECT 1 FROM usuarios WHERE (cpf=? OR email=?) AND id!=?",
                              (so_digitos(cpf), email.lower(), uid or 0)).fetchone():
        e.append("CPF ou e-mail já cadastrado.")
    return e

def login_required(fn):
    @wraps(fn)
    def w(*a, **k):
        if "uid" not in session:
            flash("Faça login para continuar.", "erro")
            return redirect(url_for("login"))
        return fn(*a, **k)
    return w

# ---------- Autenticação ----------
@app.route("/")
def index():
    return redirect(url_for("bichinhos" if "uid" in session else "login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email, senha = request.form.get("email", "").strip().lower(), request.form.get("senha", "")
        if not email or not senha:
            flash("Preencha e-mail e senha.", "erro")
        else:
            u = db().execute("SELECT * FROM usuarios WHERE email=?", (email,)).fetchone()
            if u and check_password_hash(u["senha_hash"], senha):
                session.update(uid=u["id"], nome=u["nome"], admin=bool(u["admin"]))
                return redirect(url_for("bichinhos"))
            flash("E-mail ou senha inválidos.", "erro")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------- Módulo Usuários ----------
def pode(uid): return session["admin"] or session["uid"] == uid

@app.route("/cadastro", methods=["GET", "POST"])
def cadastro():
    if request.method == "POST":
        f = request.form
        erros = validar_usuario(f)
        if not erros:
            try:
                primeiro = db().execute("SELECT COUNT(*) FROM usuarios").fetchone()[0] == 0  # 1º usuário = admin
                db().execute("INSERT INTO usuarios(nome,cpf,email,telefone,senha_hash,admin) VALUES(?,?,?,?,?,?)",
                             (f["nome"].strip(), so_digitos(f["cpf"]), f["email"].strip().lower(),
                              f["telefone"].strip(), generate_password_hash(f["senha"]), int(primeiro)))
                db().commit()
                flash("Conta criada! Faça login.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:  # UNIQUE do banco
                erros = ["CPF ou e-mail já cadastrado."]
        for e in erros: flash(e, "erro")
    return render_template("usuario_form.html", v=request.form, titulo="Criar conta", novo=True)

@app.route("/usuarios")
@login_required
def usuarios():
    if not session["admin"]: abort(403)
    return render_template("usuarios.html", us=db().execute("SELECT * FROM usuarios ORDER BY nome").fetchall())

@app.route("/usuarios/<int:uid>/editar", methods=["GET", "POST"])
@login_required
def usuario_editar(uid):
    if not pode(uid): abort(403)
    u = db().execute("SELECT * FROM usuarios WHERE id=?", (uid,)).fetchone() or abort(404)
    v = {**dict(u), "cpf": formata_cpf(u["cpf"]), "senha": ""}
    if request.method == "POST":
        f = v = request.form
        erros = validar_usuario(f, uid, exigir_senha=False)
        if not erros:
            try:
                h = generate_password_hash(f["senha"]) if f.get("senha") else u["senha_hash"]
                db().execute("UPDATE usuarios SET nome=?,cpf=?,email=?,telefone=?,senha_hash=? WHERE id=?",
                             (f["nome"].strip(), so_digitos(f["cpf"]), f["email"].strip().lower(), f["telefone"].strip(), h, uid))
                db().commit()
                flash("Dados atualizados.", "ok")
                return redirect(url_for("usuarios" if session["admin"] else "bichinhos"))
            except sqlite3.IntegrityError:
                erros = ["CPF ou e-mail já cadastrado."]
        for e in erros: flash(e, "erro")
    return render_template("usuario_form.html", v=v, titulo="Editar usuário", novo=False, uid=uid)

@app.post("/usuarios/<int:uid>/excluir")
@login_required
def usuario_excluir(uid):
    if not pode(uid): abort(403)
    if session["admin"] and uid == session["uid"]:
        flash("O administrador não pode excluir a si mesmo.", "erro")
        return redirect(url_for("usuarios"))
    db().execute("DELETE FROM usuarios WHERE id=?", (uid,)); db().commit()
    if uid == session["uid"]:
        session.clear(); flash("Conta excluída.", "ok")
        return redirect(url_for("login"))
    flash("Usuário excluído.", "ok")
    return redirect(url_for("usuarios"))

# ---------- Módulo Bichinhos (o jogo) ----------
def estagio(xp): return max(i for i, (_, t) in enumerate(ESTAGIOS) if xp >= t)

def salvar(p):
    p["estagio"] = estagio(p["xp"])
    db().execute("UPDATE bichinhos SET fome=?,felicidade=?,xp=?,estagio=?,atualizado_em=? WHERE id=?",
                 (p["fome"], p["felicidade"], p["xp"], p["estagio"], p["atualizado_em"], p["id"]))
    db().commit()

def tick(row):
    """Passagem do tempo: a cada minuto, +1 de fome e -1 de felicidade."""
    p = dict(row)
    m = int((datetime.now() - datetime.fromisoformat(p["atualizado_em"])).total_seconds() // 60)
    if m:
        p["fome"] = min(100, p["fome"] + m); p["felicidade"] = max(0, p["felicidade"] - m)
        p["atualizado_em"] = datetime.now().isoformat(); salvar(p)
    return decorar(p)

def decorar(p):
    """Campos calculados usados pelos templates (e pela resposta JSON de alimentar)."""
    p["emoji"] = ESPECIES[p["especie"]][p["estagio"]]
    p["fase"] = ESTAGIOS[p["estagio"]][0]
    p["prox"] = ESTAGIOS[p["estagio"] + 1][1] if p["estagio"] + 1 < len(ESTAGIOS) else None
    p["estado"] = "faminto" if p["fome"] >= 70 else "triste" if p["felicidade"] < 30 else "feliz"
    p["humor"] = {"faminto": "Faminto 😫", "triste": "Triste 😢", "feliz": "Feliz 😄"}[p["estado"]]
    return p

def meu_pet(pid):
    return db().execute("SELECT * FROM bichinhos WHERE id=? AND usuario_id=?", (pid, session["uid"])).fetchone() or abort(404)

def validar_pet(f, pid=0):
    nome, esp = f.get("nome", "").strip(), f.get("especie", "")
    if not nome or not esp: return ["Preencha todos os campos obrigatórios."]
    if not 2 <= len(nome) <= 20: return ["O nome deve ter de 2 a 20 caracteres."]
    if esp not in ESPECIES: return ["Espécie inválida."]
    if db().execute("SELECT 1 FROM bichinhos WHERE usuario_id=? AND nome=? AND id!=?", (session["uid"], nome, pid)).fetchone():
        return ["Você já tem um bichinho com esse nome."]
    return []

@app.route("/bichinhos")
@login_required
def bichinhos():
    rows = db().execute("SELECT * FROM bichinhos WHERE usuario_id=? ORDER BY id", (session["uid"],)).fetchall()
    return render_template("bichinhos.html", pets=[tick(r) for r in rows])

@app.route("/bichinhos/novo", methods=["GET", "POST"])
@login_required
def pet_novo():
    if request.method == "POST":
        erros = validar_pet(request.form)
        if not erros:
            cur = db().execute("INSERT INTO bichinhos(usuario_id,nome,especie,atualizado_em) VALUES(?,?,?,?)",
                               (session["uid"], request.form["nome"].strip(), request.form["especie"], datetime.now().isoformat()))
            db().commit(); flash("Um novo ovinho chegou! 🥚", "ok")
            return redirect(url_for("bichinhos", pet=cur.lastrowid))
        for e in erros: flash(e, "erro")
    return render_template("bichinho_form.html", v=request.form, titulo="Adotar bichinho", especies=ESPECIES)

@app.route("/bichinhos/<int:pid>/editar", methods=["GET", "POST"])
@login_required
def pet_editar(pid):
    p = meu_pet(pid); v = p
    if request.method == "POST":
        v = request.form; erros = validar_pet(v, pid)
        if not erros:
            db().execute("UPDATE bichinhos SET nome=?, especie=? WHERE id=?", (v["nome"].strip(), v["especie"], pid))
            db().commit(); flash("Bichinho atualizado.", "ok")
            return redirect(url_for("bichinhos", pet=pid))
        for e in erros: flash(e, "erro")
    return render_template("bichinho_form.html", v=v, titulo="Editar bichinho", especies=ESPECIES)

@app.post("/bichinhos/<int:pid>/excluir")
@login_required
def pet_excluir(pid):
    meu_pet(pid)
    db().execute("DELETE FROM bichinhos WHERE id=?", (pid,)); db().commit()
    flash("Bichinho removido.", "ok")
    return redirect(url_for("bichinhos"))

JOGOS = {"memoria": ("Memória", 8), "frutas": ("Pega-Frutas", 30), "toupeira": ("Toupeira", 20)}  # (nome, pontuação máxima)

def evoluiu(p, antes):
    return ESTAGIOS[p["estagio"]][0] if p["estagio"] > antes else None

@app.post("/bichinhos/<int:pid>/alimentar")
@login_required
def pet_alimentar(pid):
    p = tick(meu_pet(pid)); antes = p["estagio"]
    quer_json = "application/json" in request.headers.get("Accept", "")
    if p["fome"] == 0:
        if quer_json: return {"ok": False, "erro": f"{p['nome']} está sem fome!"}
        flash(f"{p['nome']} está sem fome!", "erro"); return redirect(url_for("bichinhos", pet=pid))
    p["fome"] = max(0, p["fome"] - 30); p["xp"] += 5
    salvar(p); decorar(p)
    ev = evoluiu(p, antes)
    if quer_json:
        svg = get_template_attribute("_pet.html", "pet")(p["especie"], p["estagio"], p["estado"], 260)
        campos = ("fome", "felicidade", "xp", "prox", "estagio", "fase", "humor", "estado", "emoji")
        return {"ok": True, "pet": {c: p[c] for c in campos}, "evoluiu": ev, "svg": str(svg)}
    if ev: flash(f"🎉 {p['nome']} evoluiu para {ev}!", "ok")
    return redirect(url_for("bichinhos", pet=pid))

@app.route("/bichinhos/<int:pid>/jogar")
@login_required
def pet_jogar(pid):
    p = tick(meu_pet(pid))
    if p["fome"] >= 80:
        flash(f"{p['nome']} está com muita fome para jogar. Alimente primeiro!", "erro"); return redirect(url_for("bichinhos", pet=pid))
    rec = {r["jogo"]: r["m"] for r in db().execute("SELECT jogo, MAX(pontos) m FROM partidas WHERE bichinho_id=? GROUP BY jogo", (pid,))}
    return render_template("jogar.html", p=p, jogos=JOGOS, rec=rec)

@app.post("/bichinhos/<int:pid>/jogar/<jogo>")
@login_required
def pet_pontuar(pid, jogo):
    """Recebe a pontuação do minijogo, valida no servidor e aplica a recompensa."""
    p = tick(meu_pet(pid)); antes = p["estagio"]
    pontos = (request.get_json(silent=True) or {}).get("pontos")
    if jogo not in JOGOS or type(pontos) is not int or not 0 <= pontos <= JOGOS[jogo][1]:
        return {"erro": "Pontuação inválida."}, 400
    if p["fome"] >= 80:
        return {"erro": f"{p['nome']} está com muita fome para jogar."}, 400
    mx = JOGOS[jogo][1]
    p["felicidade"] = min(100, p["felicidade"] + 10 + pontos * 20 // mx)
    p["fome"] = min(100, p["fome"] + 10); p["xp"] += 5 + pontos * 15 // mx
    salvar(p)
    db().execute("INSERT INTO partidas(bichinho_id,jogo,pontos,jogado_em) VALUES(?,?,?,?)", (pid, jogo, pontos, datetime.now().isoformat()))
    db().commit()
    return {"msg": f"Você fez {pontos} ponto(s)! {p['nome']} se divertiu muito.", "evoluiu": evoluiu(p, antes)}

init_db()
if __name__ == "__main__":
    app.run(debug=True)
