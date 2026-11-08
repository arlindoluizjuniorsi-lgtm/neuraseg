import logging
import os
import secrets
import sqlite3
import sys
import threading
import time
from datetime import datetime
from functools import wraps
from pathlib import Path

import requests
from dotenv import load_dotenv
from flask import Flask, Response, jsonify, redirect, render_template, request, session, stream_with_context, url_for

BASE = Path(__file__).resolve().parent.parent
load_dotenv(BASE / ".env")

from crypto import cifrar, decifrar  # noqa: E402  (precisa do .env carregado antes)
from dahua import DahuaClient, DahuaError  # noqa: E402
import mediamtx  # noqa: E402

DB_PATH = BASE / "data" / "neuraseg.db"

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(message)s")
log = logging.getLogger("neuraseg")

app = Flask(__name__)
app.secret_key = os.environ.get("NEURASEG_SECRET_KEY") or secrets.token_hex(32)

NEURASEG_USER = os.environ.get("NEURASEG_USER", "admin")
NEURASEG_PASS = os.environ.get("NEURASEG_PASS", "")


@app.before_request
def _log_requisicao():
    log.info("IN  %s %s de %s", request.method, request.full_path, request.headers.get("X-Forwarded-For", request.remote_addr))


# ---------------------------------------------------------------- banco ----

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.execute(
        """CREATE TABLE IF NOT EXISTS dvrs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            cliente TEXT NOT NULL,
            host TEXT NOT NULL,
            porta_http INTEGER NOT NULL DEFAULT 80,
            porta_rtsp INTEGER NOT NULL DEFAULT 554,
            usuario TEXT NOT NULL,
            senha_cifrada TEXT NOT NULL,
            canais INTEGER NOT NULL DEFAULT 4,
            ativo INTEGER NOT NULL DEFAULT 1,
            criado_em TEXT NOT NULL,
            bridge_host TEXT,
            bridge_porta_http INTEGER,
            bridge_porta_rtsp INTEGER
        )"""
    )
    colunas = {r["name"] for r in conn.execute("PRAGMA table_info(dvrs)")}
    for coluna, tipo in (("bridge_host", "TEXT"), ("bridge_porta_http", "INTEGER"), ("bridge_porta_rtsp", "INTEGER")):
        if coluna not in colunas:
            conn.execute(f"ALTER TABLE dvrs ADD COLUMN {coluna} {tipo}")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS eventos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dvr_id INTEGER NOT NULL,
            tipo TEXT NOT NULL,
            detalhe TEXT,
            criado_em TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS eventos_alarme (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dvr_id INTEGER NOT NULL,
            codigo TEXT NOT NULL,
            acao TEXT,
            indice TEXT,
            criado_em TEXT NOT NULL
        )"""
    )
    conn.commit()
    conn.close()


def registrar_evento(dvr_id: int, tipo: str, detalhe: str = ""):
    conn = get_conn()
    conn.execute(
        "INSERT INTO eventos (dvr_id, tipo, detalhe, criado_em) VALUES (?, ?, ?, ?)",
        (dvr_id, tipo, detalhe, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()


def dvr_para_cliente(row: sqlite3.Row) -> DahuaClient:
    """Quando o DVR fica atrás de uma VPN (bridge_host preenchido), falamos
    com a porta redirecionada no PC-ponte em vez do host/porta reais do
    DVR -- tudo isso fica transparente pro resto do código, que só pede
    um DahuaClient e não precisa saber se existe bridge ou não."""
    host = row["bridge_host"] or row["host"]
    porta_http = row["bridge_porta_http"] or row["porta_http"]
    porta_rtsp = row["bridge_porta_rtsp"] or row["porta_rtsp"]
    return DahuaClient(
        host=host,
        porta_http=porta_http,
        porta_rtsp=porta_rtsp,
        usuario=row["usuario"],
        senha=decifrar(row["senha_cifrada"]),
    )


# ------------------------------------------------------- eventos/alarmes ---
# Cada DVR ativo ganha uma thread que fica conectada ouvindo os eventos
# que ELE MESMO detecta (movimento, perda de vídeo, HD cheio, IVS, facial,
# placa -- o que o hardware suportar). O NeuraSeg não roda nenhuma análise
# de vídeo por conta própria, só recebe e guarda o que o dispositivo
# avisa -- por isso é uma funcionalidade barata de manter rodando.

_threads_eventos: dict[int, threading.Thread] = {}
_threads_eventos_lock = threading.Lock()


def _monitorar_eventos(dvr_id: int):
    while True:
        conn = get_conn()
        dvr = conn.execute("SELECT * FROM dvrs WHERE id = ? AND ativo = 1", (dvr_id,)).fetchone()
        conn.close()
        if not dvr:
            log.info("monitor de eventos do DVR %s encerrado (inativo/removido)", dvr_id)
            return
        cliente = dvr_para_cliente(dvr)
        try:
            for evento in cliente.eventos_stream():
                conn = get_conn()
                conn.execute(
                    "INSERT INTO eventos_alarme (dvr_id, codigo, acao, indice, criado_em) VALUES (?, ?, ?, ?, ?)",
                    (dvr_id, evento.get("Code", "?"), evento.get("action"), evento.get("index"), datetime.now().isoformat()),
                )
                conn.commit()
                conn.close()
        except DahuaError as exc:
            log.warning("monitor de eventos do DVR %s caiu: %s -- reconectando em 15s", dvr_id, exc)
        except Exception:
            log.exception("erro inesperado no monitor de eventos do DVR %s -- reconectando em 15s", dvr_id)
        time.sleep(15)


def garantir_thread_eventos(dvr_id: int):
    with _threads_eventos_lock:
        t = _threads_eventos.get(dvr_id)
        if t and t.is_alive():
            return
        t = threading.Thread(target=_monitorar_eventos, args=(dvr_id,), daemon=True, name=f"eventos-dvr{dvr_id}")
        t.start()
        _threads_eventos[dvr_id] = t


def iniciar_monitoramento_eventos():
    conn = get_conn()
    dvrs = conn.execute("SELECT id FROM dvrs WHERE ativo = 1").fetchall()
    conn.close()
    for row in dvrs:
        garantir_thread_eventos(row["id"])


# ----------------------------------------------------------------- login ----

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("autenticado"):
            return view(*args, **kwargs)
        return redirect(url_for("login", proximo=request.path))

    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = None
    if request.method == "POST":
        if request.form.get("usuario") == NEURASEG_USER and request.form.get("senha") == NEURASEG_PASS and NEURASEG_PASS:
            session["autenticado"] = True
            return redirect(request.args.get("proximo") or url_for("dashboard"))
        erro = "Usuário ou senha incorretos."
    return render_template("login.html", erro=erro)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ------------------------------------------------------------- dashboard ----

@app.route("/")
@login_required
def dashboard():
    conn = get_conn()
    dvrs = conn.execute("SELECT * FROM dvrs ORDER BY cliente, nome").fetchall()
    conn.close()
    return render_template("dashboard.html", dvrs=dvrs, secao="dashboard")


def _campo_bridge(nome):
    valor = request.form.get(nome, "").strip()
    return valor or None


@app.route("/dvrs/novo", methods=["GET", "POST"])
@login_required
def dvr_novo():
    if request.method == "POST":
        conn = get_conn()
        conn.execute(
            """INSERT INTO dvrs (nome, cliente, host, porta_http, porta_rtsp, usuario, senha_cifrada, canais, ativo, criado_em,
                                  bridge_host, bridge_porta_http, bridge_porta_rtsp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
            (
                request.form["nome"].strip(),
                request.form["cliente"].strip(),
                request.form["host"].strip(),
                int(request.form.get("porta_http") or 80),
                int(request.form.get("porta_rtsp") or 554),
                request.form["usuario"].strip(),
                cifrar(request.form["senha"]),
                int(request.form.get("canais") or 4),
                datetime.now().isoformat(),
                _campo_bridge("bridge_host"),
                int(request.form["bridge_porta_http"]) if _campo_bridge("bridge_porta_http") else None,
                int(request.form["bridge_porta_rtsp"]) if _campo_bridge("bridge_porta_rtsp") else None,
            ),
        )
        novo_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
        conn.commit()
        conn.close()
        garantir_thread_eventos(novo_id)
        return redirect(url_for("dashboard"))
    return render_template("dvr_form.html", dvr=None, secao="novo")


@app.route("/dvrs/<int:dvr_id>/editar", methods=["GET", "POST"])
@login_required
def dvr_editar(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    if not dvr:
        conn.close()
        return "DVR não encontrado", 404
    if request.method == "POST":
        nova_senha = request.form.get("senha", "").strip()
        senha_cifrada = cifrar(nova_senha) if nova_senha else dvr["senha_cifrada"]
        conn.execute(
            """UPDATE dvrs SET nome=?, cliente=?, host=?, porta_http=?, porta_rtsp=?, usuario=?,
               senha_cifrada=?, canais=?, ativo=?, bridge_host=?, bridge_porta_http=?, bridge_porta_rtsp=? WHERE id=?""",
            (
                request.form["nome"].strip(),
                request.form["cliente"].strip(),
                request.form["host"].strip(),
                int(request.form.get("porta_http") or 80),
                int(request.form.get("porta_rtsp") or 554),
                request.form["usuario"].strip(),
                senha_cifrada,
                int(request.form.get("canais") or 4),
                1 if request.form.get("ativo") else 0,
                _campo_bridge("bridge_host"),
                int(request.form["bridge_porta_http"]) if _campo_bridge("bridge_porta_http") else None,
                int(request.form["bridge_porta_rtsp"]) if _campo_bridge("bridge_porta_rtsp") else None,
                dvr_id,
            ),
        )
        conn.commit()
        conn.close()
        if request.form.get("ativo"):
            garantir_thread_eventos(dvr_id)
        return redirect(url_for("dashboard"))
    conn.close()
    return render_template("dvr_form.html", dvr=dvr)


@app.route("/dvrs/<int:dvr_id>/excluir", methods=["POST"])
@login_required
def dvr_excluir(dvr_id):
    conn = get_conn()
    conn.execute("DELETE FROM dvrs WHERE id = ?", (dvr_id,))
    conn.execute("DELETE FROM eventos WHERE dvr_id = ?", (dvr_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard"))


@app.route("/dvrs/<int:dvr_id>")
@login_required
def dvr_detalhe(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    eventos = conn.execute(
        "SELECT * FROM eventos WHERE dvr_id = ? ORDER BY id DESC LIMIT 20", (dvr_id,)
    ).fetchall()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    return render_template("dvr_detail.html", dvr=dvr, eventos=eventos)


# ------------------------------------------------------------------ api -----

@app.route("/api/dvrs/<int:dvr_id>/status")
@login_required
def api_status(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    cliente = dvr_para_cliente(dvr)
    online, detalhe = cliente.checar_online()
    resultado = {"online": online, "detalhe": detalhe}
    if online:
        try:
            resultado["hora_dvr"] = cliente.hora_atual()
        except DahuaError:
            pass
    return jsonify(resultado)


@app.route("/api/dvrs/<int:dvr_id>/storage")
@login_required
def api_storage(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    cliente = dvr_para_cliente(dvr)
    try:
        return jsonify({"discos": cliente.status_storage()})
    except DahuaError as exc:
        return jsonify({"erro": str(exc)}), 502


@app.route("/dvrs/<int:dvr_id>/snapshot")
@login_required
def snapshot(dvr_id):
    canal = int(request.args.get("canal", 1))
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cliente = dvr_para_cliente(dvr)
    try:
        imagem = cliente.snapshot(canal)
    except DahuaError as exc:
        log.warning("snapshot falhou pro DVR %s canal %s: %s", dvr_id, canal, exc)
        return "Não foi possível capturar a imagem agora", 502
    return Response(imagem, content_type="image/jpeg")


@app.route("/dvrs/<int:dvr_id>/reboot", methods=["POST"])
@login_required
def reboot(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    cliente = dvr_para_cliente(dvr)
    try:
        cliente.reboot()
    except DahuaError as exc:
        registrar_evento(dvr_id, "reboot_falhou", str(exc))
        return jsonify({"ok": False, "erro": str(exc)}), 502
    registrar_evento(dvr_id, "reboot", f"Disparado por {session.get('autenticado') and NEURASEG_USER}")
    return jsonify({"ok": True})


# -------------------------------------------------------------- gravações ---

@app.route("/dvrs/<int:dvr_id>/gravacoes")
@login_required
def gravacoes(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    return render_template("gravacoes.html", dvr=dvr)


@app.route("/api/dvrs/<int:dvr_id>/gravacoes")
@login_required
def api_gravacoes(dvr_id):
    canal = int(request.args.get("canal", 1))
    try:
        inicio = datetime.fromisoformat(request.args["inicio"])
        fim = datetime.fromisoformat(request.args["fim"])
    except (KeyError, ValueError):
        return jsonify({"erro": "Informe inicio e fim no formato AAAA-MM-DDTHH:MM"}), 400
    if fim <= inicio:
        return jsonify({"erro": "O fim precisa ser depois do início"}), 400
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    cliente = dvr_para_cliente(dvr)
    try:
        arquivos = cliente.listar_gravacoes(canal, inicio, fim)
    except DahuaError as exc:
        return jsonify({"erro": str(exc)}), 502
    return jsonify({"arquivos": arquivos})


@app.route("/dvrs/<int:dvr_id>/gravacoes/assistir")
@login_required
def gravacoes_assistir(dvr_id):
    canal = int(request.args.get("canal", 1))
    # Diferente do live, a maioria dos DVRs Dahua/Intelbras só grava o
    # stream principal -- o substream (extra) costuma nem existir pra
    # reprodução, então aqui o padrão é o contrário do live view.
    qualidade = request.args.get("qualidade", "principal")
    subtipo = 0 if qualidade == "principal" else 1
    try:
        inicio = datetime.fromisoformat(request.args["inicio"])
        fim = datetime.fromisoformat(request.args["fim"])
    except (KeyError, ValueError):
        return "Informe inicio e fim válidos", 400
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cliente = dvr_para_cliente(dvr)
    nome_path = f"dvr{dvr_id}ch{canal}play{int(inicio.timestamp())}{int(fim.timestamp())}sub{subtipo}"
    try:
        mediamtx.garantir_path(nome_path, cliente.url_rtsp_playback(canal, inicio, fim, subtipo=subtipo))
    except mediamtx.MediaMtxError as exc:
        return f"Não foi possível preparar a reprodução: {exc}", 502
    return render_template(
        "live.html", dvr=dvr, canal=canal, qualidade=qualidade, gravacao=True,
        inicio=request.args["inicio"], fim=request.args["fim"],
        path_hls=f"/live-hls/{nome_path}/index.m3u8",
    )


# -------------------------------------------------------------- live view ---

@app.route("/dvrs/<int:dvr_id>/live/<int:canal>")
@login_required
def live_canal(dvr_id, canal):
    """Registra (ou reaproveita) o path no MediaMTX pra esse canal e devolve
    o HTML do player, que vai buscar o HLS via /live-hls/<nome>/... (mesma
    origem, sem precisar expor o MediaMTX direto).

    ?qualidade=extra (padrão) usa o substream -- normalmente H264, toca em
    qualquer navegador. ?qualidade=principal usa o stream cheio -- maior
    resolução, mas em muitos DVRs Dahua/Intelbras vem em H265, que boa
    parte dos navegadores (Chrome, Firefox) não decodifica via HLS."""
    qualidade = request.args.get("qualidade", "extra")
    subtipo = 0 if qualidade == "principal" else 1
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cliente = dvr_para_cliente(dvr)
    nome_path = f"dvr{dvr_id}ch{canal}sub{subtipo}"
    try:
        mediamtx.garantir_path(nome_path, cliente.url_rtsp(canal, subtipo=subtipo))
    except mediamtx.MediaMtxError as exc:
        return f"Não foi possível preparar o live view: {exc}", 502
    return render_template(
        "live.html", dvr=dvr, canal=canal, qualidade=qualidade,
        path_hls=f"/live-hls/{nome_path}/index.m3u8",
    )


@app.route("/live-hls/<path:subpath>")
@login_required
def live_hls_proxy(subpath):
    """Proxy pros arquivos HLS (playlist .m3u8 + segmentos .ts) que o
    MediaMTX gera localmente -- assim o navegador só fala com o NeuraSeg,
    sem precisar expor a porta do MediaMTX pra fora.

    O MediaMTX usa um cookie (com um redirect de "cookieCheck") pra manter
    a sessão do HLS entre os vários pedidos (playlist -> sub-playlist ->
    segmentos). Pra isso funcionar, o proxy precisa repassar o cookie que
    o navegador manda, e devolver pro navegador o cookie que o MediaMTX
    define -- e deixar o PRÓPRIO navegador seguir os redirects (não
    resolver por baixo dos panos aqui), senão o cookie novo se perde no
    meio do caminho."""
    url = f"{mediamtx.HLS_BASE_URL}/{subpath}"
    if request.query_string:
        url += "?" + request.query_string.decode()
    cabecalhos = {}
    if request.headers.get("Cookie"):
        cabecalhos["Cookie"] = request.headers["Cookie"]
    try:
        resp = requests.get(url, headers=cabecalhos, timeout=10, stream=True, allow_redirects=False)
    except requests.RequestException as exc:
        return f"Live view indisponível: {exc}", 502

    if resp.status_code in (301, 302, 303, 307, 308):
        destino = resp.headers.get("Location", "")
        # Location vem como path local do MediaMTX (ex: /dvr2ch1/index.m3u8?cookieCheck=1)
        # -- redireciona o navegador de volta pro NOSSO proxy, mesmo path.
        destino_proxiado = "/live-hls" + destino if destino.startswith("/") else destino
        resposta = redirect(destino_proxiado, code=resp.status_code)
        if resp.headers.get("Set-Cookie"):
            resposta.headers["Set-Cookie"] = resp.headers["Set-Cookie"]
        return resposta

    if resp.status_code >= 400:
        return resp.text, resp.status_code

    def gerar():
        for chunk in resp.raw.stream(65536, decode_content=True):
            if chunk:
                yield chunk

    content_type = "application/vnd.apple.mpegurl" if subpath.endswith(".m3u8") else resp.headers.get("Content-Type", "video/mp2t")
    resposta = Response(stream_with_context(gerar()), content_type=content_type)
    if resp.headers.get("Set-Cookie"):
        resposta.headers["Set-Cookie"] = resp.headers["Set-Cookie"]
    return resposta


# ------------------------------------------------------------- eventos UI ---

@app.route("/eventos")
@login_required
def eventos():
    conn = get_conn()
    linhas = conn.execute(
        """SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
           JOIN dvrs d ON d.id = ea.dvr_id
           ORDER BY ea.id DESC LIMIT 200"""
    ).fetchall()
    conn.close()
    return render_template("eventos.html", eventos=linhas, secao="eventos")


@app.route("/api/eventos")
@login_required
def api_eventos():
    desde_id = int(request.args.get("desde_id", 0))
    conn = get_conn()
    linhas = conn.execute(
        """SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
           JOIN dvrs d ON d.id = ea.dvr_id
           WHERE ea.id > ?
           ORDER BY ea.id DESC LIMIT 200""",
        (desde_id,),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in linhas])


init_db()
iniciar_monitoramento_eventos()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8100, debug=True)
