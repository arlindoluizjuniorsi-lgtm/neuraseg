import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
import subprocess
import socket
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

import requests
from dotenv import load_dotenv
from flask import Flask, Response, jsonify, redirect, render_template, request, session, stream_with_context, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent.parent
load_dotenv(BASE / ".env")

from crypto import cifrar, decifrar  # noqa: E402  (precisa do .env carregado antes)
from dahua import DahuaClient, DahuaError, classificar_evento, escanear_rede  # noqa: E402
from onvif_client import OnvifClient  # noqa: E402
import mediamtx  # noqa: E402
import onedrive  # noqa: E402

DB_PATH = BASE / "data" / "neuraseg.db"

logging.basicConfig(level=logging.INFO, stream=sys.stdout, format="%(asctime)s %(message)s")
log = logging.getLogger("neuraseg")

app = Flask(__name__)
app.secret_key = os.environ.get("NEURASEG_SECRET_KEY") or secrets.token_hex(32)

NEURASEG_USER = os.environ.get("NEURASEG_USER", "admin")
NEURASEG_PASS = os.environ.get("NEURASEG_PASS", "")

# URL pública fixa (atrás do túnel Cloudflare) -- usada só pra montar o
# redirect_uri do OAuth do OneDrive, que precisa bater com o que está
# cadastrado no App registration do Azure (não dá pra confiar em
# request.host aqui: o Flask enxerga a requisição como http://127.0.0.1
# por trás do túnel, sem ProxyFix configurado).
NEURASEG_URL_PUBLICA = os.environ.get("NEURASEG_URL_PUBLICA", "https://neuraseg.creativeinfra.com.br")

# Licenciamento -- só entra em ação se NEURASEG_LICENCA_CHAVE estiver
# definida no .env (é assim que o instalador comercial ativa uma
# licença). Sem essa variável (como nesta instalação pessoal), nenhuma
# checagem roda -- comportamento idêntico a antes dessa funcionalidade
# existir.
NEURASEG_LICENCA_URL = os.environ.get("NEURASEG_LICENCA_URL", "https://app.creativeinfra.com.br")
NEURASEG_LICENCA_CHAVE = os.environ.get("NEURASEG_LICENCA_CHAVE", "").strip().upper()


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
            bridge_porta_rtsp INTEGER,
            tipo TEXT NOT NULL DEFAULT 'dahua'
        )"""
    )
    colunas = {r["name"] for r in conn.execute("PRAGMA table_info(dvrs)")}
    for coluna, tipo in (
        ("bridge_host", "TEXT"), ("bridge_porta_http", "INTEGER"), ("bridge_porta_rtsp", "INTEGER"),
        ("tipo", "TEXT NOT NULL DEFAULT 'dahua'"),
    ):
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
            criado_em TEXT NOT NULL,
            classificacao TEXT
        )"""
    )
    colunas_eventos_alarme = {r["name"] for r in conn.execute("PRAGMA table_info(eventos_alarme)")}
    if "classificacao" not in colunas_eventos_alarme:
        conn.execute("ALTER TABLE eventos_alarme ADD COLUMN classificacao TEXT")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS api_chaves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            criado_em TEXT NOT NULL,
            ultimo_uso TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS mosaico_presets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            nome TEXT NOT NULL,
            cams TEXT NOT NULL,
            criado_em TEXT NOT NULL,
            layout_n INTEGER NOT NULL DEFAULT 9
        )"""
    )
    colunas_mp = {r["name"] for r in conn.execute("PRAGMA table_info(mosaico_presets)")}
    if "layout_n" not in colunas_mp:
        conn.execute("ALTER TABLE mosaico_presets ADD COLUMN layout_n INTEGER NOT NULL DEFAULT 9")
    conn.execute(
        """CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            usuario TEXT NOT NULL UNIQUE,
            senha_hash TEXT NOT NULL,
            papel TEXT NOT NULL DEFAULT 'operador',
            ativo INTEGER NOT NULL DEFAULT 1,
            criado_em TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS usuario_dvrs (
            usuario_id INTEGER NOT NULL,
            dvr_id INTEGER NOT NULL,
            PRIMARY KEY (usuario_id, dvr_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tv_dispositivos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario_id INTEGER NOT NULL,
            nome TEXT NOT NULL DEFAULT 'TV sem nome',
            token_hash TEXT NOT NULL UNIQUE,
            criado_em TEXT NOT NULL,
            ultimo_uso TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tv_pareamentos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            codigo TEXT NOT NULL UNIQUE,
            device_id TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL DEFAULT 'pendente',
            usuario_id INTEGER,
            token TEXT,
            criado_em TEXT NOT NULL,
            expira_em TEXT NOT NULL
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tv_dispositivo_dvrs (
            dispositivo_id INTEGER NOT NULL,
            dvr_id INTEGER NOT NULL,
            PRIMARY KEY (dispositivo_id, dvr_id)
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS licenca_sistema (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            chave TEXT,
            status TEXT,
            max_dvrs INTEGER,
            inclui_app_tv INTEGER DEFAULT 0,
            fingerprint TEXT,
            ativada_em TEXT,
            data_vencimento TEXT,
            ultima_verificacao TEXT,
            dias_restantes_carencia INTEGER,
            ultimo_erro TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS tv_mosaico_canais (
            dispositivo_id INTEGER NOT NULL,
            dvr_id INTEGER NOT NULL,
            canal INTEGER NOT NULL,
            ordem INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (dispositivo_id, dvr_id, canal)
        )"""
    )
    # ---- backup em nuvem (por DVR, cada cliente linka a própria conta) ----
    conn.execute(
        """CREATE TABLE IF NOT EXISTS dvr_nuvem_config (
            dvr_id INTEGER PRIMARY KEY,
            provider TEXT NOT NULL DEFAULT 'onedrive',
            ativo INTEGER NOT NULL DEFAULT 0,
            enviar_movimento INTEGER NOT NULL DEFAULT 0,
            enviar_pessoa INTEGER NOT NULL DEFAULT 1,
            enviar_veiculo INTEGER NOT NULL DEFAULT 1,
            enviar_continuo INTEGER NOT NULL DEFAULT 0,
            duracao_clipe_segundos INTEGER NOT NULL DEFAULT 20,
            pasta_destino TEXT NOT NULL DEFAULT 'NeuraSeg',
            conta_email TEXT,
            access_token_cifrado TEXT,
            refresh_token_cifrado TEXT,
            token_expira_em TEXT,
            criado_em TEXT NOT NULL,
            atualizado_em TEXT
        )"""
    )
    conn.execute(
        """CREATE TABLE IF NOT EXISTS gravacoes_nuvem (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            dvr_id INTEGER NOT NULL,
            canal INTEGER NOT NULL,
            evento_alarme_id INTEGER,
            classificacao TEXT,
            origem TEXT NOT NULL DEFAULT 'evento',
            inicio TEXT NOT NULL,
            fim TEXT NOT NULL,
            nome_arquivo TEXT,
            tamanho_bytes INTEGER,
            hash_sha256 TEXT,
            arquivo_remoto_id TEXT,
            status TEXT NOT NULL DEFAULT 'pendente',
            tentativas INTEGER NOT NULL DEFAULT 0,
            erro TEXT,
            criado_em TEXT NOT NULL,
            enviado_em TEXT
        )"""
    )
    conn.commit()
    # Bootstrap: se ainda não existe nenhum usuário, cria um admin a partir
    # das credenciais que já estavam no .env -- assim ninguém fica trancado
    # de fora depois dessa atualização.
    if conn.execute("SELECT COUNT(*) AS n FROM usuarios").fetchone()["n"] == 0 and NEURASEG_PASS:
        conn.execute(
            "INSERT INTO usuarios (nome, usuario, senha_hash, papel, ativo, criado_em) VALUES (?, ?, ?, 'admin', 1, ?)",
            (NEURASEG_USER, NEURASEG_USER, generate_password_hash(NEURASEG_PASS), datetime.now().isoformat()),
        )
        conn.commit()
        log.info("Usuário admin '%s' criado a partir do .env (bootstrap)", NEURASEG_USER)
    conn.close()


# ------------------------------------------------------------- licenciamento ---
# Só roda quando NEURASEG_LICENCA_CHAVE está definida no .env (instalação
# comercial via instalador). Ativa uma vez contra o NeuraBusiness e depois
# verifica 1x/dia -- igual o NeuraDesk já faz, pra quem comprou a licença
# continuar valendo.

def _calcular_fingerprint() -> str:
    """Impressão digital deste servidor, usada pra travar a licença nele.
    Não fica salva só no banco -- se alguém copiar o banco pra outro
    servidor, a fingerprint calculada lá seria diferente."""
    hostname = socket.gethostname()
    mac = uuid.getnode()
    base = f"{hostname}-{mac}"
    return hashlib.sha256(base.encode()).hexdigest()[:32]


def _licenca_atual():
    conn = get_conn()
    conn.execute("INSERT OR IGNORE INTO licenca_sistema (id) VALUES (1)")
    conn.commit()
    lic = conn.execute("SELECT * FROM licenca_sistema WHERE id = 1").fetchone()
    conn.close()
    return lic


def _ativar_licenca():
    conn = get_conn()
    lic = conn.execute("SELECT * FROM licenca_sistema WHERE id = 1").fetchone()
    if lic and lic["fingerprint"]:
        conn.close()
        return  # já ativada nesse servidor, nada a fazer
    fingerprint = _calcular_fingerprint()
    try:
        resp = requests.post(
            f"{NEURASEG_LICENCA_URL}/api/licencas-neuraseg/ativar",
            json={"chave": NEURASEG_LICENCA_CHAVE, "fingerprint": fingerprint},
            timeout=15,
        )
        dados = resp.json()
    except Exception as exc:
        log.warning("[LICENCA] não foi possível ativar: %s", exc)
        conn.close()
        return
    if not dados.get("ok"):
        log.warning("[LICENCA] ativação recusada: %s", dados.get("erro"))
        conn.execute(
            "UPDATE licenca_sistema SET chave = ?, ultimo_erro = ? WHERE id = 1",
            (NEURASEG_LICENCA_CHAVE, dados.get("erro")),
        )
        conn.commit()
        conn.close()
        return
    conn.execute(
        """UPDATE licenca_sistema SET chave = ?, status = ?, max_dvrs = ?, inclui_app_tv = ?,
           fingerprint = ?, ativada_em = ?, data_vencimento = ?, ultima_verificacao = ?, ultimo_erro = NULL
           WHERE id = 1""",
        (NEURASEG_LICENCA_CHAVE, dados.get("status", "ativa"), dados.get("max_dvrs"),
         1 if dados.get("inclui_app_tv") else 0, fingerprint, datetime.now().isoformat(),
         dados.get("data_vencimento"), datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    log.info("[LICENCA] ativada com sucesso pra '%s'", dados.get("empresa_nome", ""))


def _loop_verificar_licenca():
    """Roda em segundo plano, 1x por dia, confirmando com o NeuraBusiness
    que a licença continua em dia. Se a checagem falhar (sem internet,
    servidor fora do ar), mantém o último status conhecido -- não
    bloqueia o cliente por uma instabilidade momentânea."""
    while True:
        try:
            lic = _licenca_atual()
            if lic["fingerprint"]:
                try:
                    resp = requests.post(
                        f"{NEURASEG_LICENCA_URL}/api/licencas-neuraseg/verificar",
                        json={"chave": NEURASEG_LICENCA_CHAVE, "fingerprint": lic["fingerprint"]},
                        timeout=15,
                    )
                    dados = resp.json()
                    conn = get_conn()
                    if dados.get("ok"):
                        conn.execute(
                            """UPDATE licenca_sistema SET status = ?, max_dvrs = ?, inclui_app_tv = ?,
                               data_vencimento = ?, ultima_verificacao = ?, dias_restantes_carencia = ?,
                               ultimo_erro = NULL WHERE id = 1""",
                            (dados.get("situacao"), dados.get("max_dvrs"), 1 if dados.get("inclui_app_tv") else 0,
                             dados.get("data_vencimento"), datetime.now().isoformat(),
                             dados.get("dias_restantes_carencia")),
                        )
                    else:
                        conn.execute("UPDATE licenca_sistema SET ultimo_erro = ? WHERE id = 1", (dados.get("erro"),))
                    conn.commit()
                    conn.close()
                except Exception as exc:
                    conn = get_conn()
                    conn.execute("UPDATE licenca_sistema SET ultimo_erro = ? WHERE id = 1", (str(exc),))
                    conn.commit()
                    conn.close()
            else:
                _ativar_licenca()
        except Exception:
            log.exception("[LICENCA] erro no loop de verificação")
        time.sleep(86400)


def iniciar_verificacao_licenca():
    if not NEURASEG_LICENCA_CHAVE:
        return
    t = threading.Thread(target=_loop_verificar_licenca, daemon=True, name="licenca")
    t.start()


@app.before_request
def _checar_licenca_bloqueada():
    """Derruba usuários não-admin em qualquer requisição se a licença
    ficar bloqueada/cancelada -- admin sempre entra, pra conseguir ver o
    aviso e regularizar. Sem NEURASEG_LICENCA_CHAVE configurada (ex: esta
    instalação pessoal), essa checagem nem roda."""
    if not NEURASEG_LICENCA_CHAVE or request.endpoint in ("static", "login", "logout"):
        return None
    usuario = usuario_atual()
    if not usuario or usuario["papel"] == "admin":
        return None
    lic = _licenca_atual()
    if lic["status"] in ("bloqueada", "cancelada"):
        session.clear()
        return redirect(url_for("login", bloqueado=1))
    return None


def registrar_evento(dvr_id: int, tipo: str, detalhe: str = ""):
    conn = get_conn()
    conn.execute(
        "INSERT INTO eventos (dvr_id, tipo, detalhe, criado_em) VALUES (?, ?, ?, ?)",
        (dvr_id, tipo, detalhe, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()


def dvr_para_cliente(row: sqlite3.Row):
    """Quando o DVR fica atrás de uma VPN (bridge_host preenchido), falamos
    com a porta redirecionada no PC-ponte em vez do host/porta reais do
    DVR -- tudo isso fica transparente pro resto do código, que só pede
    um cliente e não precisa saber se existe bridge ou não.

    O tipo ('dahua' ou 'onvif') decide qual classe usar -- as duas expõem
    os mesmos nomes de método, então o resto do código nem precisa saber
    qual é qual."""
    host = row["bridge_host"] or row["host"]
    porta_http = row["bridge_porta_http"] or row["porta_http"]
    porta_rtsp = row["bridge_porta_rtsp"] or row["porta_rtsp"]
    classe = OnvifClient if row["tipo"] == "onvif" else DahuaClient
    return classe(
        host=host,
        porta_http=porta_http,
        porta_rtsp=porta_rtsp,
        usuario=row["usuario"],
        senha=decifrar(row["senha_cifrada"]),
    )


# --------------------------------------------------------------- usuários ---
# Três papéis: admin (tudo), operador (só visualização -- live, gravações,
# eventos) e técnico (manutenção -- live, eventos, reiniciar DVR). Cada
# usuário não-admin só vê/acessa os DVRs explicitamente liberados pra ele
# em usuario_dvrs.

PERMISSOES_PAPEL = {
    "admin": {"ver", "live", "gravacoes", "eventos", "reboot", "gerenciar"},
    "operador": {"ver", "live", "gravacoes", "eventos"},
    "tecnico": {"ver", "live", "eventos", "reboot"},
}

PAPEIS_LABEL = {"admin": "Administrador", "operador": "Operador de monitoramento", "tecnico": "Técnico de reparo"}


def usuario_atual():
    uid = session.get("usuario_id")
    if not uid:
        return None
    conn = get_conn()
    u = conn.execute("SELECT * FROM usuarios WHERE id = ? AND ativo = 1", (uid,)).fetchone()
    conn.close()
    return u


def papel_pode(papel: str, acao: str) -> bool:
    return acao in PERMISSOES_PAPEL.get(papel, set())


def dvr_acessivel(usuario, dvr_id: int) -> bool:
    if usuario["papel"] == "admin":
        return True
    conn = get_conn()
    r = conn.execute(
        "SELECT 1 FROM usuario_dvrs WHERE usuario_id = ? AND dvr_id = ?", (usuario["id"], dvr_id)
    ).fetchone()
    conn.close()
    return r is not None


def dvrs_do_usuario(usuario):
    conn = get_conn()
    if usuario["papel"] == "admin":
        dvrs = conn.execute("SELECT * FROM dvrs ORDER BY cliente, nome").fetchall()
    else:
        dvrs = conn.execute(
            """SELECT d.* FROM dvrs d JOIN usuario_dvrs ud ON ud.dvr_id = d.id
               WHERE ud.usuario_id = ? ORDER BY d.cliente, d.nome""",
            (usuario["id"],),
        ).fetchall()
    conn.close()
    return dvrs


def dvrs_do_dispositivo(dispositivo):
    """DVRs liberados numa TV específica -- subconjunto escolhido na hora
    do pareamento (ou editado depois), sempre dentro do que o usuário
    dono da TV já podia ver. É esse filtro (não o da conta) que decide o
    que aparece no app de TV."""
    conn = get_conn()
    dvrs = conn.execute(
        """SELECT d.* FROM dvrs d JOIN tv_dispositivo_dvrs td ON td.dvr_id = d.id
           WHERE td.dispositivo_id = ? ORDER BY d.cliente, d.nome""",
        (dispositivo["id"],),
    ).fetchall()
    conn.close()
    return dvrs


def dvr_acessivel_tv(dispositivo_id: int, dvr_id: int) -> bool:
    conn = get_conn()
    r = conn.execute(
        "SELECT 1 FROM tv_dispositivo_dvrs WHERE dispositivo_id = ? AND dvr_id = ?", (dispositivo_id, dvr_id)
    ).fetchone()
    conn.close()
    return r is not None


def requer_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        u = usuario_atual()
        if not u:
            return redirect(url_for("login", proximo=request.path))
        if u["papel"] != "admin":
            return "Acesso restrito a administradores.", 403
        return view(*args, **kwargs)

    return wrapped


@app.context_processor
def _injetar_usuario():
    return {"usuario_logado": usuario_atual(), "PAPEIS_LABEL": PAPEIS_LABEL}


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
        if dvr["tipo"] == "onvif":
            log.info("monitor de eventos do DVR %s não iniciado (ONVIF ainda não suporta eventos)", dvr_id)
            return
        cliente = dvr_para_cliente(dvr)
        try:
            for evento in cliente.eventos_stream():
                classificacao = classificar_evento(evento)
                agora = datetime.now()
                conn = get_conn()
                cursor = conn.execute(
                    "INSERT INTO eventos_alarme (dvr_id, codigo, acao, indice, criado_em, classificacao) VALUES (?, ?, ?, ?, ?, ?)",
                    (dvr_id, evento.get("Code", "?"), evento.get("action"), evento.get("index"), agora.isoformat(), classificacao),
                )
                conn.commit()
                evento_id = cursor.lastrowid
                conn.close()
                if evento.get("action") == "Start":
                    _enfileirar_gravacao_nuvem_se_configurado(
                        dvr_id=dvr_id, canal_bruto=evento.get("index"), codigo=evento.get("Code", ""),
                        classificacao=classificacao, evento_alarme_id=evento_id, quando=agora,
                    )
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


# ------------------------------------------------------------ nuvem (backup) ---
# Cada DVR pode linkar sua própria conta de nuvem (dvr_nuvem_config). Quando
# um evento bate com o que o cliente escolheu mandar (pessoa/veículo/
# movimento genérico), entra uma linha em gravacoes_nuvem com status
# 'pendente' -- quem efetivamente baixa o clipe do DVR e sobe pra nuvem é o
# worker _loop_fila_nuvem, numa fila separada (pra não travar o monitor de
# eventos esperando um upload terminar).

_CODIGOS_MOVIMENTO_GENERICO = {"videomotion"}
_TENTATIVAS_MAX_NUVEM = 5


def _config_nuvem(dvr_id: int):
    conn = get_conn()
    cfg = conn.execute("SELECT * FROM dvr_nuvem_config WHERE dvr_id = ?", (dvr_id,)).fetchone()
    conn.close()
    return cfg


def _enfileirar_gravacao_nuvem_se_configurado(dvr_id, canal_bruto, codigo, classificacao, evento_alarme_id, quando):
    cfg = _config_nuvem(dvr_id)
    if not cfg or not cfg["ativo"] or not cfg["refresh_token_cifrado"]:
        return
    if classificacao == "pessoa" and not cfg["enviar_pessoa"]:
        return
    if classificacao == "veiculo" and not cfg["enviar_veiculo"]:
        return
    if classificacao is None:
        if (codigo or "").strip().lower() not in _CODIGOS_MOVIMENTO_GENERICO or not cfg["enviar_movimento"]:
            return
    try:
        # O "index" do evento de alarme da Dahua é 0-based; o resto do
        # NeuraSeg (RTSP, live, playback) numera canal a partir de 1.
        canal = int(canal_bruto) + 1
    except (TypeError, ValueError):
        canal = 1
    duracao = cfg["duracao_clipe_segundos"] or 20
    fim = quando + timedelta(seconds=duracao)
    conn = get_conn()
    conn.execute(
        """INSERT INTO gravacoes_nuvem (dvr_id, canal, evento_alarme_id, classificacao, origem, inicio, fim, status, criado_em)
           VALUES (?, ?, ?, ?, 'evento', ?, ?, 'pendente', ?)""",
        (dvr_id, canal, evento_alarme_id, classificacao, quando.isoformat(), fim.isoformat(), datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()


def _access_token_nuvem(cfg) -> str:
    """Garante um access_token válido pra conta de nuvem linkada nesse DVR,
    renovando com o refresh_token quando o atual já tiver vencido (ou
    perto disso) e persistindo o resultado -- assim o worker nunca precisa
    que alguém faça login de novo."""
    expira_em = cfg["token_expira_em"]
    if expira_em and datetime.fromisoformat(expira_em) > datetime.now():
        return decifrar(cfg["access_token_cifrado"])
    refresh_token = decifrar(cfg["refresh_token_cifrado"])
    tokens = onedrive.renovar_token(refresh_token)
    conn = get_conn()
    conn.execute(
        """UPDATE dvr_nuvem_config SET access_token_cifrado = ?, refresh_token_cifrado = ?,
           token_expira_em = ?, atualizado_em = ? WHERE dvr_id = ?""",
        (
            cifrar(tokens["access_token"]),
            cifrar(tokens["refresh_token"]) if tokens["refresh_token"] else cfg["refresh_token_cifrado"],
            tokens["expira_em"], datetime.now().isoformat(), cfg["dvr_id"],
        ),
    )
    conn.commit()
    conn.close()
    return tokens["access_token"]


def _baixar_clipe_mp4(dvr, canal: int, inicio: datetime, fim: datetime) -> bytes:
    """Reconecta no DVR via RTSP de playback e remuxa pra MP4 em memória --
    mesma técnica da rota de download manual (/gravacoes/baixar), só que
    devolvendo os bytes em vez de fazer stream pro navegador."""
    cliente = dvr_para_cliente(dvr)
    duracao = (fim - inicio).total_seconds()
    url_rtsp = cliente.url_rtsp_playback(canal, inicio, fim, subtipo=0)
    comando = [
        "ffmpeg", "-rtsp_transport", "tcp", "-i", url_rtsp,
        "-t", str(int(duracao) + 2), "-c", "copy", "-f", "mp4",
        "-movflags", "frag_keyframe+empty_moov", "-loglevel", "error", "-",
    ]
    resultado = subprocess.run(comando, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=int(duracao) + 60)
    return resultado.stdout


def _adiar_ou_falhar_gravacao_nuvem(linha, mensagem: str):
    tentativas = linha["tentativas"] + 1
    status = "pendente" if tentativas < _TENTATIVAS_MAX_NUVEM else "falhou"
    conn = get_conn()
    conn.execute(
        "UPDATE gravacoes_nuvem SET status = ?, erro = ?, tentativas = ? WHERE id = ?",
        (status, mensagem[:500], tentativas, linha["id"]),
    )
    conn.commit()
    conn.close()


def _enviar_gravacao_nuvem(linha):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (linha["dvr_id"],)).fetchone()
    cfg = conn.execute("SELECT * FROM dvr_nuvem_config WHERE dvr_id = ?", (linha["dvr_id"],)).fetchone()
    conn.close()
    if not dvr or not cfg or not cfg["ativo"] or not cfg["refresh_token_cifrado"]:
        _adiar_ou_falhar_gravacao_nuvem(linha, "DVR removido ou nuvem desconectada")
        return
    try:
        inicio = datetime.fromisoformat(linha["inicio"])
        fim = datetime.fromisoformat(linha["fim"])
        conteudo = _baixar_clipe_mp4(dvr, linha["canal"], inicio, fim)
        if not conteudo:
            raise RuntimeError("DVR não retornou nenhum dado de vídeo pro período pedido")
        rotulo = linha["classificacao"] or "movimento"
        nome_arquivo = f"{dvr['nome']}_canal{linha['canal']}_{rotulo}_{inicio:%Y%m%d_%H%M%S}.mp4".replace(" ", "_")
        access_token = _access_token_nuvem(cfg)
        item = onedrive.enviar_arquivo(access_token, cfg["pasta_destino"], nome_arquivo, conteudo)
        # Confere que o arquivo realmente chegou inteiro buscando ele de
        # volta na nuvem e comparando o tamanho -- é o "envio verificado"
        # que vai aparecer no painel.
        conferido = onedrive.obter_item(access_token, item["id"])
        if conferido.get("size") != len(conteudo):
            raise RuntimeError(f"Tamanho divergente após o envio (local={len(conteudo)}, nuvem={conferido.get('size')})")
        conn = get_conn()
        conn.execute(
            """UPDATE gravacoes_nuvem SET status = 'enviado', nome_arquivo = ?, tamanho_bytes = ?,
               hash_sha256 = ?, arquivo_remoto_id = ?, enviado_em = ?, erro = NULL WHERE id = ?""",
            (nome_arquivo, len(conteudo), hashlib.sha256(conteudo).hexdigest(), item["id"], datetime.now().isoformat(), linha["id"]),
        )
        conn.commit()
        conn.close()
        log.info("gravação %s (dvr %s, canal %s) enviada pra nuvem com sucesso", linha["id"], linha["dvr_id"], linha["canal"])
    except Exception as exc:
        log.warning("falha ao enviar gravação %s pra nuvem: %s", linha["id"], exc)
        _adiar_ou_falhar_gravacao_nuvem(linha, str(exc))


def _processar_proxima_gravacao_nuvem() -> bool:
    conn = get_conn()
    linha = conn.execute(
        "SELECT * FROM gravacoes_nuvem WHERE status = 'pendente' ORDER BY id LIMIT 1"
    ).fetchone()
    conn.close()
    if not linha:
        return False
    _enviar_gravacao_nuvem(linha)
    return True


def _loop_fila_nuvem():
    while True:
        try:
            processou = _processar_proxima_gravacao_nuvem()
        except Exception:
            log.exception("erro inesperado no worker da fila de nuvem")
            processou = False
        time.sleep(2 if processou else 10)


def iniciar_fila_nuvem():
    threading.Thread(target=_loop_fila_nuvem, daemon=True, name="fila-nuvem").start()


# ----------------------------------------------------------------- login ----

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if usuario_atual():
            return view(*args, **kwargs)
        return redirect(url_for("login", proximo=request.path))

    return wrapped


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def requer_api_key(view):
    """Pras rotas /api/v1/* -- autenticação própria do NeuraSeg (pra
    integrações externas), separada do login por sessão usado na UI."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        cabecalho = request.headers.get("Authorization", "")
        token = cabecalho[7:] if cabecalho.startswith("Bearer ") else request.args.get("api_key", "")
        if not token:
            return jsonify({"erro": "Faltou a API key (header Authorization: Bearer <token>)"}), 401
        conn = get_conn()
        chave = conn.execute("SELECT * FROM api_chaves WHERE token_hash = ?", (_hash_token(token),)).fetchone()
        if chave:
            conn.execute("UPDATE api_chaves SET ultimo_uso = ? WHERE id = ?", (datetime.now().isoformat(), chave["id"]))
            conn.commit()
        conn.close()
        if not chave:
            return jsonify({"erro": "API key inválida"}), 401
        return view(*args, **kwargs)

    return wrapped


# ------------------------------------------------------------ TVs/pareamento ---
# Permite que um app de TV (Android TV) se pareie com uma conta do NeuraSeg
# via QR Code -- sem precisar digitar usuário/senha no controle remoto. A TV
# chama /tv/pareamento/iniciar, mostra o QR com a URL de confirmação, e fica
# consultando /tv/pareamento/status/<device_id> até alguém confirmar pelo
# celular (já logado). Depois disso ela usa só o token (Bearer), igual as
# chaves de /api/v1, mas esse token já carrega o usuário e os DVRs liberados
# pra ele -- não precisa configurar DVR nenhum na TV.

TV_PAREAMENTO_VALIDADE_MIN = 10


def _gerar_codigo_pareamento() -> str:
    alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # sem O/0/I/1 pra não confundir
    return "".join(secrets.choice(alfabeto) for _ in range(6))


def usuario_tv_atual():
    """Resolve o usuário dono do token Bearer de uma TV pareada (ou None).
    Mesmo esquema de autenticação do requer_api_key, mas carregando o
    usuário (e suas permissões/DVRs) em vez de uma chave genérica."""
    cabecalho = request.headers.get("Authorization", "")
    token = cabecalho[7:] if cabecalho.startswith("Bearer ") else request.args.get("tv_token", "")
    if not token:
        return None, None
    conn = get_conn()
    dispositivo = conn.execute(
        "SELECT * FROM tv_dispositivos WHERE token_hash = ?", (_hash_token(token),)
    ).fetchone()
    usuario = None
    if dispositivo:
        usuario = conn.execute(
            "SELECT * FROM usuarios WHERE id = ? AND ativo = 1", (dispositivo["usuario_id"],)
        ).fetchone()
        conn.execute("UPDATE tv_dispositivos SET ultimo_uso = ? WHERE id = ?", (datetime.now().isoformat(), dispositivo["id"]))
        conn.commit()
    conn.close()
    return dispositivo, usuario


def _licenca_bloqueia_acesso() -> bool:
    """True se essa instalação tem licença comercial configurada E ela
    está bloqueada/cancelada. Sem NEURASEG_LICENCA_CHAVE (instalação sem
    licenciamento, como a pessoal), nunca bloqueia nada."""
    if not NEURASEG_LICENCA_CHAVE:
        return False
    lic = _licenca_atual()
    return lic["status"] in ("bloqueada", "cancelada")


def requer_tv_token(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        dispositivo, usuario = usuario_tv_atual()
        if not dispositivo or not usuario:
            return jsonify({"erro": "token de TV inválido ou revogado"}), 401
        if _licenca_bloqueia_acesso():
            return jsonify({"erro": "acesso suspenso -- licença do NeuraSeg pendente"}), 402
        request.tv_usuario = usuario
        request.tv_dispositivo = dispositivo
        return view(*args, **kwargs)

    return wrapped


@app.route("/tv/descobrir")
def tv_descobrir():
    """Endpoint propositalmente leve e sem autenticação -- só confirma
    que esse endereço é um NeuraSeg de verdade. Usado pela busca
    automática do app de TV na rede local (ele varre a sub-rede toda
    tentando essa rota em cada IP, pra achar o servidor sem precisar
    digitar nada). Não devolve nenhum dado sensível."""
    return jsonify({"neuraseg": True})


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = "O acesso está temporariamente suspenso por pendência de licença. Contate o administrador." if request.args.get("bloqueado") else None
    if request.method == "POST":
        conn = get_conn()
        u = conn.execute(
            "SELECT * FROM usuarios WHERE usuario = ? AND ativo = 1", (request.form.get("usuario", "").strip(),)
        ).fetchone()
        conn.close()
        if u and check_password_hash(u["senha_hash"], request.form.get("senha", "")):
            session["usuario_id"] = u["id"]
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
    usuario = usuario_atual()
    dvrs = dvrs_do_usuario(usuario)
    filtro, params = _filtro_dvrs_usuario_sql(usuario) if papel_pode(usuario["papel"], "eventos") else ("", [])
    conn = get_conn()
    eventos_24h = 0
    ultimos_eventos = []
    sparkline_eventos = [0] * 24
    if papel_pode(usuario["papel"], "eventos"):
        eventos_24h = conn.execute(
            f"""SELECT COUNT(*) AS n FROM eventos_alarme ea
                WHERE ea.criado_em > datetime('now', '-1 day') {filtro}""",
            params,
        ).fetchone()["n"]
        ultimos_eventos = conn.execute(
            f"""SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
                JOIN dvrs d ON d.id = ea.dvr_id
                WHERE 1=1 {filtro} ORDER BY ea.id DESC LIMIT 6""",
            params,
        ).fetchall()
        por_hora = conn.execute(
            f"""SELECT CAST((julianday('now') - julianday(ea.criado_em)) * 24 AS INTEGER) AS horas_atras,
                       COUNT(*) AS n
                FROM eventos_alarme ea
                WHERE ea.criado_em > datetime('now', '-1 day') {filtro}
                GROUP BY horas_atras""",
            params,
        ).fetchall()
        for r in por_hora:
            idx = 23 - min(r["horas_atras"], 23)
            sparkline_eventos[idx] += r["n"]
    total_usuarios = conn.execute("SELECT COUNT(*) AS n FROM usuarios WHERE ativo = 1").fetchone()["n"] if usuario["papel"] == "admin" else None
    conn.close()
    total_canais = sum(d["canais"] for d in dvrs)
    pico = max(sparkline_eventos) or 1
    sparkline_pontos = " ".join(
        f"{i * (100 / 23):.1f},{28 - (v / pico) * 26:.1f}" for i, v in enumerate(sparkline_eventos)
    )
    return render_template(
        "visao_geral.html", dvrs=dvrs, eventos_24h=eventos_24h, ultimos_eventos=ultimos_eventos,
        total_usuarios=total_usuarios, total_canais=total_canais, sparkline_pontos=sparkline_pontos, secao="home",
    )


@app.route("/dispositivos")
@login_required
def dispositivos():
    dvrs = dvrs_do_usuario(usuario_atual())
    return render_template("dispositivos.html", dvrs=dvrs, secao="dispositivos")


def _campo_bridge(nome):
    valor = request.form.get(nome, "").strip()
    return valor or None


@app.route("/dvrs/novo", methods=["GET", "POST"])
@requer_admin
def dvr_novo():
    if request.method == "POST":
        conn = get_conn()
        conn.execute(
            """INSERT INTO dvrs (nome, cliente, host, porta_http, porta_rtsp, usuario, senha_cifrada, canais, ativo, criado_em,
                                  bridge_host, bridge_porta_http, bridge_porta_rtsp, tipo)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)""",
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
                request.form.get("tipo", "dahua"),
            ),
        )
        novo_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
        conn.commit()
        conn.close()
        garantir_thread_eventos(novo_id)
        return redirect(url_for("dispositivos"))
    prefill = {"host": request.args.get("host", ""), "porta_http": request.args.get("porta_http", 80)}
    return render_template("dvr_form.html", dvr=None, secao="novo", prefill=prefill)


@app.route("/dvrs/<int:dvr_id>/editar", methods=["GET", "POST"])
@requer_admin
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
               senha_cifrada=?, canais=?, ativo=?, bridge_host=?, bridge_porta_http=?, bridge_porta_rtsp=?, tipo=? WHERE id=?""",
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
                request.form.get("tipo", "dahua"),
                dvr_id,
            ),
        )
        conn.commit()
        conn.close()
        if request.form.get("ativo"):
            garantir_thread_eventos(dvr_id)
        return redirect(url_for("dispositivos"))
    conn.close()
    return render_template("dvr_form.html", dvr=dvr)


@app.route("/dvrs/<int:dvr_id>/excluir", methods=["POST"])
@requer_admin
def dvr_excluir(dvr_id):
    conn = get_conn()
    conn.execute("DELETE FROM dvrs WHERE id = ?", (dvr_id,))
    conn.execute("DELETE FROM eventos WHERE dvr_id = ?", (dvr_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("dispositivos"))


@app.route("/dvrs/<int:dvr_id>")
@login_required
def dvr_detalhe(dvr_id):
    if not dvr_acessivel(usuario_atual(), dvr_id):
        return "Acesso negado a este dispositivo.", 403
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    eventos = conn.execute(
        "SELECT * FROM eventos WHERE dvr_id = ? ORDER BY id DESC LIMIT 20", (dvr_id,)
    ).fetchall()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    return render_template("dvr_detail.html", dvr=dvr, eventos=eventos)


# -------------------------------------------------------- nuvem (backup) UI ---

def _redirect_uri_onedrive() -> str:
    return f"{NEURASEG_URL_PUBLICA}{url_for('onedrive_callback')}"


@app.route("/dvrs/<int:dvr_id>/nuvem")
@login_required
def dvr_nuvem(dvr_id):
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return "Acesso negado", 403
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    cfg = conn.execute("SELECT * FROM dvr_nuvem_config WHERE dvr_id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    return render_template(
        "nuvem.html", dvr=dvr, cfg=cfg, onedrive_configurado=onedrive.client_configurado(),
    )


@app.route("/dvrs/<int:dvr_id>/nuvem/config", methods=["POST"])
@login_required
def dvr_nuvem_config_salvar(dvr_id):
    usuario = usuario_atual()
    if usuario["papel"] != "admin" or not dvr_acessivel(usuario, dvr_id):
        return "Acesso restrito a administradores.", 403
    ativo = 1 if request.form.get("ativo") else 0
    enviar_movimento = 1 if request.form.get("enviar_movimento") else 0
    enviar_pessoa = 1 if request.form.get("enviar_pessoa") else 0
    enviar_veiculo = 1 if request.form.get("enviar_veiculo") else 0
    duracao = request.form.get("duracao_clipe_segundos", type=int) or 20
    duracao = max(5, min(duracao, 120))
    pasta = (request.form.get("pasta_destino") or "NeuraSeg").strip().strip("/") or "NeuraSeg"
    agora = datetime.now().isoformat()
    conn = get_conn()
    existe = conn.execute("SELECT 1 FROM dvr_nuvem_config WHERE dvr_id = ?", (dvr_id,)).fetchone()
    if existe:
        conn.execute(
            """UPDATE dvr_nuvem_config SET ativo=?, enviar_movimento=?, enviar_pessoa=?, enviar_veiculo=?,
               duracao_clipe_segundos=?, pasta_destino=?, atualizado_em=? WHERE dvr_id=?""",
            (ativo, enviar_movimento, enviar_pessoa, enviar_veiculo, duracao, pasta, agora, dvr_id),
        )
    else:
        conn.execute(
            """INSERT INTO dvr_nuvem_config (dvr_id, ativo, enviar_movimento, enviar_pessoa, enviar_veiculo,
               duracao_clipe_segundos, pasta_destino, criado_em, atualizado_em)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (dvr_id, ativo, enviar_movimento, enviar_pessoa, enviar_veiculo, duracao, pasta, agora, agora),
        )
    conn.commit()
    conn.close()
    return redirect(url_for("dvr_nuvem", dvr_id=dvr_id))


@app.route("/dvrs/<int:dvr_id>/nuvem/onedrive/conectar")
@login_required
def dvr_nuvem_onedrive_conectar(dvr_id):
    usuario = usuario_atual()
    if usuario["papel"] != "admin" or not dvr_acessivel(usuario, dvr_id):
        return "Acesso restrito a administradores.", 403
    if not onedrive.client_configurado():
        return "OneDrive não configurado no servidor (faltam as credenciais do Azure no .env).", 503
    estado = secrets.token_urlsafe(24)
    session["nuvem_oauth_estado"] = estado
    session["nuvem_oauth_dvr_id"] = dvr_id
    return redirect(onedrive.url_autorizacao(_redirect_uri_onedrive(), estado))


@app.route("/nuvem/onedrive/callback")
@login_required
def onedrive_callback():
    erro = request.args.get("error_description") or request.args.get("error")
    dvr_id = session.pop("nuvem_oauth_dvr_id", None)
    estado_esperado = session.pop("nuvem_oauth_estado", None)
    if erro:
        return f"A Microsoft recusou a autorização: {erro}", 400
    if not dvr_id or not estado_esperado or request.args.get("state") != estado_esperado:
        return "Sessão de autorização inválida ou expirada -- tente conectar de novo.", 400
    usuario = usuario_atual()
    if not usuario or usuario["papel"] != "admin" or not dvr_acessivel(usuario, dvr_id):
        return "Acesso negado", 403
    try:
        tokens = onedrive.trocar_codigo_por_token(request.args["code"], _redirect_uri_onedrive())
        perfil = onedrive.info_usuario(tokens["access_token"])
    except (onedrive.OneDriveError, KeyError) as exc:
        return f"Não foi possível concluir a conexão com o OneDrive: {exc}", 502
    agora = datetime.now().isoformat()
    conn = get_conn()
    existe = conn.execute("SELECT 1 FROM dvr_nuvem_config WHERE dvr_id = ?", (dvr_id,)).fetchone()
    if existe:
        conn.execute(
            """UPDATE dvr_nuvem_config SET access_token_cifrado=?, refresh_token_cifrado=?, token_expira_em=?,
               conta_email=?, atualizado_em=? WHERE dvr_id=?""",
            (cifrar(tokens["access_token"]), cifrar(tokens["refresh_token"]), tokens["expira_em"],
             perfil.get("email"), agora, dvr_id),
        )
    else:
        conn.execute(
            """INSERT INTO dvr_nuvem_config (dvr_id, access_token_cifrado, refresh_token_cifrado, token_expira_em,
               conta_email, criado_em, atualizado_em) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (dvr_id, cifrar(tokens["access_token"]), cifrar(tokens["refresh_token"]), tokens["expira_em"],
             perfil.get("email"), agora, agora),
        )
    conn.commit()
    conn.close()
    return redirect(url_for("dvr_nuvem", dvr_id=dvr_id))


@app.route("/dvrs/<int:dvr_id>/nuvem/onedrive/desconectar", methods=["POST"])
@login_required
def dvr_nuvem_onedrive_desconectar(dvr_id):
    usuario = usuario_atual()
    if usuario["papel"] != "admin" or not dvr_acessivel(usuario, dvr_id):
        return "Acesso restrito a administradores.", 403
    conn = get_conn()
    conn.execute(
        """UPDATE dvr_nuvem_config SET ativo=0, access_token_cifrado=NULL, refresh_token_cifrado=NULL,
           token_expira_em=NULL, conta_email=NULL, atualizado_em=? WHERE dvr_id=?""",
        (datetime.now().isoformat(), dvr_id),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("dvr_nuvem", dvr_id=dvr_id))


@app.route("/api/dvrs/<int:dvr_id>/nuvem/quota")
@login_required
def api_dvr_nuvem_quota(dvr_id):
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return jsonify({"erro": "acesso negado"}), 403
    cfg = _config_nuvem(dvr_id)
    if not cfg or not cfg["refresh_token_cifrado"]:
        return jsonify({"conectado": False})
    try:
        token = _access_token_nuvem(cfg)
        info = onedrive.quota(token)
    except onedrive.OneDriveError as exc:
        return jsonify({"conectado": True, "erro": str(exc)})
    return jsonify({"conectado": True, "conta_email": cfg["conta_email"], **info})


@app.route("/api/dvrs/<int:dvr_id>/nuvem/gravacoes")
@login_required
def api_dvr_nuvem_gravacoes(dvr_id):
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return jsonify({"erro": "acesso negado"}), 403
    filtro = request.args.get("filtro", "todos")
    sql = "SELECT * FROM gravacoes_nuvem WHERE dvr_id = ?"
    params = [dvr_id]
    if filtro == "pessoa":
        sql += " AND classificacao = 'pessoa'"
    elif filtro == "veiculo":
        sql += " AND classificacao = 'veiculo'"
    elif filtro == "pendentes":
        sql += " AND status IN ('pendente', 'falhou')"
    sql += " ORDER BY id DESC LIMIT 200"
    conn = get_conn()
    linhas = conn.execute(sql, params).fetchall()
    conn.close()
    return jsonify([dict(r) for r in linhas])


# ------------------------------------------------------------------ api -----

@app.route("/api/dvrs/<int:dvr_id>/status")
@login_required
def api_status(dvr_id):
    if not dvr_acessivel(usuario_atual(), dvr_id):
        return jsonify({"erro": "acesso negado"}), 403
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
    if not dvr_acessivel(usuario_atual(), dvr_id):
        return jsonify({"erro": "acesso negado"}), 403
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
    if not dvr_acessivel(usuario_atual(), dvr_id):
        return "Acesso negado", 403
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
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id):
        return jsonify({"erro": "acesso negado"}), 403
    if not papel_pode(usuario["papel"], "reboot"):
        return jsonify({"erro": "seu perfil não tem permissão pra reiniciar dispositivos"}), 403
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
    registrar_evento(dvr_id, "reboot", f"Disparado por {usuario['nome']}")
    return jsonify({"ok": True})


# -------------------------------------------------------------- gravações ---

@app.route("/dvrs/<int:dvr_id>/gravacoes")
@login_required
def gravacoes(dvr_id):
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return "Acesso negado", 403
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    return render_template("gravacoes.html", dvr=dvr)


@app.route("/api/dvrs/<int:dvr_id>/gravacoes")
@login_required
def api_gravacoes(dvr_id):
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return jsonify({"erro": "acesso negado"}), 403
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
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return "Acesso negado", 403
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
    except (mediamtx.MediaMtxError, DahuaError) as exc:
        return f"Não foi possível preparar a reprodução: {exc}", 502
    return render_template(
        "live.html", dvr=dvr, canal=canal, qualidade=qualidade, gravacao=True,
        inicio=request.args["inicio"], fim=request.args["fim"],
        filepath=request.args.get("filepath", ""),
        path_hls=f"/live-hls/{nome_path}/index.m3u8",
    )


@app.route("/dvrs/<int:dvr_id>/gravacoes/baixar")
@login_required
def gravacoes_baixar(dvr_id):
    """Baixa um TRECHO da gravação (não precisa ser o arquivo inteiro):
    reconecta no DVR via RTSP de playback e remuxa pra MP4 na hora,
    direto pro navegador, sem guardar nada em disco na VPS."""
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return "Acesso negado", 403
    canal = int(request.args.get("canal", 1))
    qualidade = request.args.get("qualidade", "principal")
    subtipo = 0 if qualidade == "principal" else 1
    try:
        inicio = datetime.fromisoformat(request.args["inicio"])
        fim = datetime.fromisoformat(request.args["fim"])
    except (KeyError, ValueError):
        return "Informe inicio e fim válidos", 400
    duracao = (fim - inicio).total_seconds()
    if duracao <= 0 or duracao > 3600 * 3:
        return "Período inválido (máximo de 3 horas por download)", 400
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cliente = dvr_para_cliente(dvr)
    url_rtsp = cliente.url_rtsp_playback(canal, inicio, fim, subtipo=subtipo)
    nome_arquivo = f"{dvr['nome']}_canal{canal}_{inicio:%Y%m%d_%H%M}.mp4".replace(" ", "_")
    comando = [
        "ffmpeg", "-rtsp_transport", "tcp", "-i", url_rtsp,
        "-t", str(int(duracao) + 2), "-c", "copy", "-f", "mp4",
        "-movflags", "frag_keyframe+empty_moov", "-loglevel", "error", "-",
    ]
    processo = subprocess.Popen(comando, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def gerar():
        try:
            while True:
                pedaco = processo.stdout.read(65536)
                if not pedaco:
                    break
                yield pedaco
        finally:
            processo.terminate()

    registrar_evento(dvr_id, "download_gravacao", f"Canal {canal}, {inicio} até {fim}")
    return Response(
        stream_with_context(gerar()), mimetype="video/mp4",
        headers={"Content-Disposition": f'attachment; filename="{nome_arquivo}"'},
    )


@app.route("/dvrs/<int:dvr_id>/gravacoes/baixar-arquivo")
@login_required
def gravacoes_baixar_arquivo(dvr_id):
    """Baixa o arquivo original (.dav) completo, exatamente como está
    gravado no DVR -- mais rápido que remuxar (não precisa reprocessar),
    mas abre só em player que entenda .dav (ex: VLC)."""
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "gravacoes"):
        return "Acesso negado", 403
    caminho = request.args.get("filepath", "")
    if not caminho.startswith("/"):
        return "Caminho inválido", 400
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cliente = dvr_para_cliente(dvr)
    try:
        resp = cliente.baixar_arquivo(caminho)
    except DahuaError as exc:
        return str(exc), 502
    nome_arquivo = caminho.rsplit("/", 1)[-1]

    def gerar():
        for pedaco in resp.iter_content(65536):
            if pedaco:
                yield pedaco

    registrar_evento(dvr_id, "download_arquivo_original", caminho)
    return Response(
        stream_with_context(gerar()), mimetype="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{nome_arquivo}"'},
    )


# -------------------------------------------------------------- live view ---

def _preparar_live(dvr, canal, qualidade):
    """Registra (ou reaproveita) o path no MediaMTX pra esse canal e
    devolve o path_hls -- usado tanto pela tela de um canal só quanto
    pelas grades (várias câmeras na mesma página)."""
    subtipo = 0 if qualidade == "principal" else 1
    cliente = dvr_para_cliente(dvr)
    nome_path = f"dvr{dvr['id']}ch{canal}sub{subtipo}"
    mediamtx.garantir_path(nome_path, cliente.url_rtsp(canal, subtipo=subtipo))
    return f"/live-hls/{nome_path}/index.m3u8"


@app.route("/dvrs/<int:dvr_id>/live/<int:canal>")
@login_required
def live_canal(dvr_id, canal):
    """?qualidade=extra (padrão) usa o substream -- normalmente H264, toca
    em qualquer navegador. ?qualidade=principal usa o stream cheio --
    maior resolução, mas em muitos DVRs Dahua/Intelbras vem em H265, que
    boa parte dos navegadores (Chrome, Firefox) não decodifica via HLS."""
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "live"):
        return "Acesso negado", 403
    qualidade = request.args.get("qualidade", "extra")
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    try:
        path_hls = _preparar_live(dvr, canal, qualidade)
    except (mediamtx.MediaMtxError, DahuaError) as exc:
        return f"Não foi possível preparar o live view: {exc}", 502
    return render_template("live.html", dvr=dvr, canal=canal, qualidade=qualidade, path_hls=path_hls)


@app.route("/api/dvrs/<int:dvr_id>/live/<int:canal>/preparar")
@login_required
def api_preparar_live(dvr_id, canal):
    """Versão em JSON do live_canal -- usada pelas grades (mosaico e grade
    por DVR), que mostram várias câmeras na mesma página e precisam só do
    path_hls de cada uma, sem renderizar uma página inteira por câmera."""
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "live"):
        return jsonify({"erro": "acesso negado"}), 403
    qualidade = request.args.get("qualidade", "extra")
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    try:
        path_hls = _preparar_live(dvr, canal, qualidade)
    except (mediamtx.MediaMtxError, DahuaError) as exc:
        return jsonify({"erro": str(exc)}), 502
    return jsonify({"path_hls": path_hls})


@app.route("/dvrs/<int:dvr_id>/live-grade")
@login_required
def dvr_live_grade(dvr_id):
    """Mostra TODOS os canais desse DVR numa grade, ao vivo, na mesma tela."""
    usuario = usuario_atual()
    if not dvr_acessivel(usuario, dvr_id) or not papel_pode(usuario["papel"], "live"):
        return "Acesso negado", 403
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return "DVR não encontrado", 404
    cameras = [{"dvr_id": dvr_id, "canal": i, "titulo": f"Canal {i}"} for i in range(1, dvr["canais"] + 1)]
    return render_template("grade.html", titulo_pagina=f"Grade — {dvr['nome']}", cameras=cameras, secao="dispositivos")


@app.route("/mosaico")
@login_required
def mosaico():
    """Central de monitoramento: árvore de DVRs/câmeras com arrastar-e-soltar
    pra montar um mosaico (1/4/9/16/25 posições), com vídeo ao vivo de
    verdade em cada posição e favoritos salvos por usuário no banco."""
    usuario = usuario_atual()
    if not papel_pode(usuario["papel"], "live"):
        return "Acesso negado", 403
    dvrs = dvrs_do_usuario(usuario)
    dvrs_js = [
        {
            "id": dvr["id"],
            "name": dvr["nome"],
            "cams": [[f"{dvr['id']}:{i}", f"CAM {i:02d}"] for i in range(1, dvr["canais"] + 1)],
        }
        for dvr in dvrs
    ]
    conn = get_conn()
    presets = conn.execute(
        "SELECT * FROM mosaico_presets WHERE usuario_id = ? ORDER BY nome", (usuario["id"],)
    ).fetchall()
    conn.close()
    presets_js = [
        {"id": p["id"], "name": p["nome"], "n": p["layout_n"], "slots": json.loads(p["cams"])}
        for p in presets
    ]
    return render_template("mosaico.html", dvrs_js=dvrs_js, presets_js=presets_js, secao="mosaico")


@app.route("/mosaico/presets", methods=["POST"])
@login_required
def mosaico_preset_salvar():
    usuario = usuario_atual()
    dados = request.get_json(force=True, silent=True) or {}
    nome = (dados.get("nome") or "").strip()
    n = int(dados.get("n") or 9)
    slots = dados.get("slots") or []
    if not nome:
        return jsonify({"erro": "Informe um nome"}), 400
    conn = get_conn()
    conn.execute(
        "INSERT INTO mosaico_presets (usuario_id, nome, cams, layout_n, criado_em) VALUES (?, ?, ?, ?, ?)",
        (usuario["id"], nome, json.dumps(slots), n, datetime.now().isoformat()),
    )
    novo_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
    conn.commit()
    conn.close()
    return jsonify({"ok": True, "id": novo_id})


@app.route("/mosaico/presets/<int:preset_id>/excluir", methods=["POST"])
@login_required
def mosaico_preset_excluir(preset_id):
    usuario = usuario_atual()
    conn = get_conn()
    conn.execute("DELETE FROM mosaico_presets WHERE id = ? AND usuario_id = ?", (preset_id, usuario["id"]))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/live-hls/<path:subpath>")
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
    meio do caminho.

    Sem @login_required porque o app de TV não tem sessão/cookie de login
    -- ele manda o token da TV (Bearer ou ?tv_token=) nessa mesma rota, já
    que é ela que o player (ExoPlayer) usa direto pra buscar os segmentos."""
    usuario = usuario_atual()
    dispositivo_tv = None
    if not usuario:
        dispositivo_tv, usuario = usuario_tv_atual()
    if not usuario:
        return redirect(url_for("login", proximo=request.path))
    if dispositivo_tv and _licenca_bloqueia_acesso():
        return "Acesso suspenso -- licença do NeuraSeg pendente", 402
    casa = re.match(r"dvr(\d+)ch", subpath)
    if casa:
        dvr_id = int(casa.group(1))
        # Pedido de uma TV pareada: vale o que FOI LIBERADO NELA, não tudo
        # que a conta que pareou enxerga -- senão o filtro por dispositivo
        # (tv_dispositivo_dvrs) viraria só decoração na listagem.
        if dispositivo_tv:
            if not dvr_acessivel_tv(dispositivo_tv["id"], dvr_id):
                return "Acesso negado", 403
        elif not dvr_acessivel(usuario, dvr_id):
            return "Acesso negado", 403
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


# --------------------------------------------------------------- scan/lote ---

@app.route("/scan", methods=["GET", "POST"])
@requer_admin
def scan_rede():
    resultados = None
    erro = None
    cidr = ""
    if request.method == "POST":
        cidr = request.form.get("cidr", "").strip()
        try:
            resultados = escanear_rede(cidr)
        except ValueError as exc:
            erro = str(exc)
        except Exception as exc:  # falha de rede/permissão inesperada
            erro = f"Erro ao escanear: {exc}"
    return render_template("scan.html", resultados=resultados, erro=erro, cidr=cidr, secao="scan")


@app.route("/senha-lote", methods=["GET", "POST"])
@requer_admin
def senha_lote():
    resultado = None
    if request.method == "POST":
        ids = request.form.getlist("dvr_id")
        nova_senha = request.form.get("nova_senha", "")
        usuario_alvo = request.form.get("usuario_alvo", "").strip()
        resultado = []
        conn = get_conn()
        dvrs = conn.execute(f"SELECT * FROM dvrs WHERE id IN ({','.join('?' * len(ids))})", ids).fetchall() if ids else []
        conn.close()
        for dvr in dvrs:
            cliente = dvr_para_cliente(dvr)
            usuario = usuario_alvo or dvr["usuario"]
            try:
                cliente.trocar_senha(usuario, nova_senha)
                resultado.append({"dvr": dvr["nome"], "ok": True, "detalhe": "Senha alterada"})
                if usuario == dvr["usuario"]:
                    conn = get_conn()
                    conn.execute("UPDATE dvrs SET senha_cifrada = ? WHERE id = ?", (cifrar(nova_senha), dvr["id"]))
                    conn.commit()
                    conn.close()
                registrar_evento(dvr["id"], "senha_alterada_lote", f"usuário {usuario}")
            except DahuaError as exc:
                resultado.append({"dvr": dvr["nome"], "ok": False, "detalhe": str(exc)})
    conn = get_conn()
    dvrs = conn.execute("SELECT * FROM dvrs WHERE ativo = 1 ORDER BY cliente, nome").fetchall()
    conn.close()
    return render_template("senha_lote.html", dvrs=dvrs, resultado=resultado, secao="senha_lote")


# ------------------------------------------------------------- eventos UI ---

def _filtro_dvrs_usuario_sql(usuario):
    """Retorna (fragmento_sql, params) pra restringir uma query por
    eventos_alarme.dvr_id aos DVRs que o usuário pode ver -- vazio/sem
    filtro pra admin."""
    if usuario["papel"] == "admin":
        return "", []
    conn = get_conn()
    ids = [r["dvr_id"] for r in conn.execute("SELECT dvr_id FROM usuario_dvrs WHERE usuario_id = ?", (usuario["id"],))]
    conn.close()
    if not ids:
        return " AND 0", []
    return f" AND ea.dvr_id IN ({','.join('?' * len(ids))})", ids


@app.route("/eventos")
@login_required
def eventos():
    usuario = usuario_atual()
    if not papel_pode(usuario["papel"], "eventos"):
        return "Acesso negado", 403
    filtro, params = _filtro_dvrs_usuario_sql(usuario)
    conn = get_conn()
    linhas = conn.execute(
        f"""SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
           JOIN dvrs d ON d.id = ea.dvr_id
           WHERE 1=1 {filtro}
           ORDER BY ea.id DESC LIMIT 200""",
        params,
    ).fetchall()
    conn.close()
    return render_template("eventos.html", eventos=linhas, secao="eventos")


@app.route("/api/eventos")
@login_required
def api_eventos():
    usuario = usuario_atual()
    if not papel_pode(usuario["papel"], "eventos"):
        return jsonify({"erro": "acesso negado"}), 403
    desde_id = int(request.args.get("desde_id", 0))
    filtro, params = _filtro_dvrs_usuario_sql(usuario)
    conn = get_conn()
    linhas = conn.execute(
        f"""SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
           JOIN dvrs d ON d.id = ea.dvr_id
           WHERE ea.id > ? {filtro}
           ORDER BY ea.id DESC LIMIT 200""",
        [desde_id] + params,
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in linhas])


# ---------------------------------------------------------------- API key ---

@app.route("/api-chaves", methods=["GET", "POST"])
@requer_admin
def api_chaves():
    token_novo = None
    if request.method == "POST":
        nome = request.form.get("nome", "").strip() or "sem nome"
        token_novo = secrets.token_urlsafe(32)
        conn = get_conn()
        conn.execute(
            "INSERT INTO api_chaves (nome, token_hash, criado_em) VALUES (?, ?, ?)",
            (nome, _hash_token(token_novo), datetime.now().isoformat()),
        )
        conn.commit()
        conn.close()
    conn = get_conn()
    chaves = conn.execute("SELECT * FROM api_chaves ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("api_chaves.html", chaves=chaves, token_novo=token_novo, secao="api")


@app.route("/api-chaves/<int:chave_id>/revogar", methods=["POST"])
@requer_admin
def api_chave_revogar(chave_id):
    conn = get_conn()
    conn.execute("DELETE FROM api_chaves WHERE id = ?", (chave_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("api_chaves"))


@app.route("/api/v1/dvrs")
@requer_api_key
def api_v1_dvrs():
    conn = get_conn()
    dvrs = conn.execute("SELECT id, nome, cliente, host, canais, ativo FROM dvrs ORDER BY cliente, nome").fetchall()
    conn.close()
    return jsonify([dict(r) for r in dvrs])


@app.route("/api/v1/dvrs/<int:dvr_id>/status")
@requer_api_key
def api_v1_status(dvr_id):
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    online, detalhe = dvr_para_cliente(dvr).checar_online()
    return jsonify({"online": online, "detalhe": detalhe})


@app.route("/api/v1/eventos")
@requer_api_key
def api_v1_eventos():
    desde_id = int(request.args.get("desde_id", 0))
    conn = get_conn()
    linhas = conn.execute(
        """SELECT ea.*, d.nome AS dvr_nome FROM eventos_alarme ea
           JOIN dvrs d ON d.id = ea.dvr_id
           WHERE ea.id > ? ORDER BY ea.id DESC LIMIT 500""",
        (desde_id,),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in linhas])


# ------------------------------------------------------------ TVs/pareamento ---

@app.route("/tv/pareamento/iniciar", methods=["POST"])
def tv_pareamento_iniciar():
    """Chamado pelo APP DE TV (sem login nenhum) quando ele abre a tela de
    pareamento. Devolve um código de 6 letras/números pra exibir na tela
    (digitável, caso o usuário prefira) e um device_id -- a TV guarda esse
    device_id e fica consultando /tv/pareamento/status/<device_id> até
    alguém confirmar pelo celular. A TV monta o próprio QR Code localmente
    a partir de url_confirmacao (string simples, sem precisar de nenhuma
    lib de imagem aqui no servidor)."""
    conn = get_conn()
    for _ in range(10):
        codigo = _gerar_codigo_pareamento()
        if not conn.execute("SELECT 1 FROM tv_pareamentos WHERE codigo = ?", (codigo,)).fetchone():
            break
    else:
        conn.close()
        return jsonify({"erro": "não foi possível gerar um código, tente de novo"}), 500
    device_id = secrets.token_urlsafe(24)
    agora = datetime.now()
    expira_em = agora.timestamp() + TV_PAREAMENTO_VALIDADE_MIN * 60
    conn.execute(
        "INSERT INTO tv_pareamentos (codigo, device_id, status, criado_em, expira_em) VALUES (?, ?, 'pendente', ?, ?)",
        (codigo, device_id, agora.isoformat(), datetime.fromtimestamp(expira_em).isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({
        "device_id": device_id,
        "codigo": codigo,
        "url_confirmacao": url_for("tv_confirmar", codigo=codigo, _external=True),
        "validade_segundos": TV_PAREAMENTO_VALIDADE_MIN * 60,
    })


@app.route("/tv/pareamento/status/<device_id>")
def tv_pareamento_status(device_id):
    """A TV consulta isso em loop (a cada 2-3s, por exemplo) esperando
    status virar 'confirmado'. O token só é devolvido UMA vez -- assim
    que a TV o recebe aqui, apagamos o registro de pareamento (o token
    definitivo já está salvo em tv_dispositivos; esse aqui era só a
    'ponte' temporária do processo de pareamento)."""
    conn = get_conn()
    p = conn.execute("SELECT * FROM tv_pareamentos WHERE device_id = ?", (device_id,)).fetchone()
    if not p:
        conn.close()
        return jsonify({"status": "expirado"})
    if p["status"] == "pendente" and datetime.now().isoformat() > p["expira_em"]:
        conn.execute("DELETE FROM tv_pareamentos WHERE id = ?", (p["id"],))
        conn.commit()
        conn.close()
        return jsonify({"status": "expirado"})
    if p["status"] != "confirmado":
        conn.close()
        return jsonify({"status": p["status"]})
    usuario = conn.execute("SELECT nome FROM usuarios WHERE id = ?", (p["usuario_id"],)).fetchone()
    token = p["token"]
    conn.execute("DELETE FROM tv_pareamentos WHERE id = ?", (p["id"],))
    conn.commit()
    conn.close()
    return jsonify({"status": "confirmado", "token": token, "usuario_nome": usuario["nome"] if usuario else ""})


@app.route("/tv/confirmar/<codigo>", methods=["GET", "POST"])
@login_required
def tv_confirmar(codigo):
    """Página aberta no CELULAR (já logado) ao escanear o QR Code exibido
    na TV. Confirma que o usuário logado autoriza aquela TV, e escolhe
    aqui mesmo quais DVRs ela vai mostrar (pode ser só um) -- por padrão
    vêm todos marcados, pra quem só quer aceitar e seguir."""
    usuario = usuario_atual()
    dvrs_disponiveis = dvrs_do_usuario(usuario)
    conn = get_conn()
    p = conn.execute("SELECT * FROM tv_pareamentos WHERE codigo = ?", (codigo.upper(),)).fetchone()
    if not p or p["status"] != "pendente" or datetime.now().isoformat() > p["expira_em"]:
        conn.close()
        return render_template("tv_confirmar.html", erro="Código inválido ou expirado. Gere um novo na TV.", codigo=codigo)

    if request.method == "POST":
        nome_tv = (request.form.get("nome") or "").strip() or "TV sem nome"
        permitidos = {d["id"] for d in dvrs_disponiveis}
        selecionados = {int(x) for x in request.form.getlist("dvr_id") if x.isdigit()} & permitidos
        if not selecionados:
            conn.close()
            return render_template(
                "tv_confirmar.html", codigo=codigo.upper(), nome_tv=nome_tv,
                dvrs=dvrs_disponiveis, selecionados=set(),
                erro_selecao="Selecione ao menos um DVR pra essa TV mostrar.",
            )
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO tv_dispositivos (usuario_id, nome, token_hash, criado_em) VALUES (?, ?, ?, ?)",
            (usuario["id"], nome_tv, _hash_token(token), datetime.now().isoformat()),
        )
        dispositivo_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
        conn.executemany(
            "INSERT INTO tv_dispositivo_dvrs (dispositivo_id, dvr_id) VALUES (?, ?)",
            [(dispositivo_id, dvr_id) for dvr_id in selecionados],
        )
        conn.execute(
            "UPDATE tv_pareamentos SET status = 'confirmado', usuario_id = ?, token = ? WHERE id = ?",
            (usuario["id"], token, p["id"]),
        )
        conn.commit()
        conn.close()
        return render_template("tv_confirmar.html", sucesso=True, nome_tv=nome_tv)

    conn.close()
    return render_template("tv_confirmar.html", codigo=codigo.upper(), dvrs=dvrs_disponiveis, selecionados={d["id"] for d in dvrs_disponiveis})


@app.route("/tv/dispositivos")
@login_required
def tv_dispositivos():
    """Lista as TVs pareadas -- admin vê todas (com o nome de quem pareou
    cada uma), os demais usuários só veem (e revogam) as próprias."""
    usuario = usuario_atual()
    conn = get_conn()
    if usuario["papel"] == "admin":
        dispositivos = conn.execute(
            """SELECT td.*, u.nome AS usuario_nome FROM tv_dispositivos td
               JOIN usuarios u ON u.id = td.usuario_id ORDER BY td.criado_em DESC"""
        ).fetchall()
    else:
        dispositivos = conn.execute(
            "SELECT * FROM tv_dispositivos WHERE usuario_id = ? ORDER BY criado_em DESC", (usuario["id"],)
        ).fetchall()
    dispositivos = [dict(d, dvrs_nomes=[
        r["nome"] for r in conn.execute(
            """SELECT d.nome FROM dvrs d JOIN tv_dispositivo_dvrs td ON td.dvr_id = d.id
               WHERE td.dispositivo_id = ? ORDER BY d.nome""",
            (d["id"],),
        )
    ]) for d in dispositivos]
    conn.close()
    return render_template("tv_dispositivos.html", dispositivos=dispositivos, secao="tv")


@app.route("/tv/dispositivos/<int:dispositivo_id>/editar", methods=["GET", "POST"])
@login_required
def tv_dispositivo_editar(dispositivo_id):
    """Troca quais DVRs uma TV já pareada mostra, sem precisar parear de
    novo -- útil quando o cliente ganha/perde uma câmera, por exemplo."""
    usuario = usuario_atual()
    conn = get_conn()
    disp = conn.execute("SELECT * FROM tv_dispositivos WHERE id = ?", (dispositivo_id,)).fetchone()
    if not disp or (usuario["papel"] != "admin" and disp["usuario_id"] != usuario["id"]):
        conn.close()
        return "Acesso negado", 403
    dono = conn.execute("SELECT * FROM usuarios WHERE id = ?", (disp["usuario_id"],)).fetchone()
    dvrs_disponiveis = dvrs_do_usuario(dono)  # a TV nunca pode ver mais do que a conta que a pareou

    if request.method == "POST":
        permitidos = {d["id"] for d in dvrs_disponiveis}
        selecionados = {int(x) for x in request.form.getlist("dvr_id") if x.isdigit()} & permitidos
        if not selecionados:
            conn.close()
            return render_template(
                "tv_dispositivo_editar.html", dispositivo=disp, dvrs=dvrs_disponiveis,
                selecionados=set(), erro="Selecione ao menos um DVR.",
            )
        conn.execute("DELETE FROM tv_dispositivo_dvrs WHERE dispositivo_id = ?", (dispositivo_id,))
        conn.executemany(
            "INSERT INTO tv_dispositivo_dvrs (dispositivo_id, dvr_id) VALUES (?, ?)",
            [(dispositivo_id, dvr_id) for dvr_id in selecionados],
        )
        conn.commit()
        conn.close()
        return redirect(url_for("tv_dispositivos"))

    selecionados = {r["dvr_id"] for r in conn.execute("SELECT dvr_id FROM tv_dispositivo_dvrs WHERE dispositivo_id = ?", (dispositivo_id,))}
    conn.close()
    return render_template("tv_dispositivo_editar.html", dispositivo=disp, dvrs=dvrs_disponiveis, selecionados=selecionados)


@app.route("/tv/dispositivos/<int:dispositivo_id>/mosaico", methods=["GET", "POST"])
@login_required
def tv_dispositivo_mosaico(dispositivo_id):
    """Escolhe quais canais (não só quais DVRs) essa TV mostra na tela de
    mosaico -- até 9, pra não pesar demais num TV box comum. O app
    também deixa montar isso direto nele; os dois mexem na mesma
    tabela, então o que foi feito num lugar aparece no outro."""
    usuario = usuario_atual()
    conn = get_conn()
    disp = conn.execute("SELECT * FROM tv_dispositivos WHERE id = ?", (dispositivo_id,)).fetchone()
    if not disp or (usuario["papel"] != "admin" and disp["usuario_id"] != usuario["id"]):
        conn.close()
        return "Acesso negado", 403

    # só os canais dos DVRs que JÁ estão liberados nessa TV especificamente
    dvrs_liberados = conn.execute(
        """SELECT d.* FROM dvrs d JOIN tv_dispositivo_dvrs td ON td.dvr_id = d.id
           WHERE td.dispositivo_id = ? ORDER BY d.nome""",
        (dispositivo_id,),
    ).fetchall()

    if request.method == "POST":
        ids_liberados = {d["id"] for d in dvrs_liberados}
        pares = []
        for valor in request.form.getlist("canal"):
            dvr_id_str, canal_str = valor.split(":")
            dvr_id, canal = int(dvr_id_str), int(canal_str)
            if dvr_id in ids_liberados:
                pares.append((dvr_id, canal))
        pares = pares[:4]
        conn.execute("DELETE FROM tv_mosaico_canais WHERE dispositivo_id = ?", (dispositivo_id,))
        conn.executemany(
            "INSERT INTO tv_mosaico_canais (dispositivo_id, dvr_id, canal, ordem) VALUES (?, ?, ?, ?)",
            [(dispositivo_id, dvr_id, canal, i) for i, (dvr_id, canal) in enumerate(pares)],
        )
        conn.commit()
        conn.close()
        return redirect(url_for("tv_dispositivos"))

    selecionados = {
        (r["dvr_id"], r["canal"])
        for r in conn.execute("SELECT dvr_id, canal FROM tv_mosaico_canais WHERE dispositivo_id = ?", (dispositivo_id,))
    }
    conn.close()
    return render_template(
        "tv_dispositivo_mosaico.html", dispositivo=disp, dvrs=dvrs_liberados, selecionados=selecionados,
    )


@app.route("/tv/dispositivos/<int:dispositivo_id>/revogar", methods=["POST"])
@login_required
def tv_dispositivo_revogar(dispositivo_id):
    usuario = usuario_atual()
    conn = get_conn()
    if usuario["papel"] == "admin":
        conn.execute("DELETE FROM tv_dispositivos WHERE id = ?", (dispositivo_id,))
    else:
        conn.execute("DELETE FROM tv_dispositivos WHERE id = ? AND usuario_id = ?", (dispositivo_id, usuario["id"]))
    conn.execute("DELETE FROM tv_dispositivo_dvrs WHERE dispositivo_id = ?", (dispositivo_id,))
    conn.execute("DELETE FROM tv_mosaico_canais WHERE dispositivo_id = ?", (dispositivo_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("tv_dispositivos"))


@app.route("/tv/api/dvrs")
@requer_tv_token
def tv_api_dvrs():
    """Lista os DVRs/canais liberados NESSA TV -- subconjunto escolhido no
    pareamento (ou editado depois em /tv/dispositivos), não todos os DVRs
    da conta que pareou."""
    dvrs = dvrs_do_dispositivo(request.tv_dispositivo)
    return jsonify([
        {
            "id": dvr["id"],
            "nome": dvr["nome"],
            "cliente": dvr["cliente"],
            "canais": [{"canal": i, "titulo": f"Canal {i}"} for i in range(1, dvr["canais"] + 1)],
        }
        for dvr in dvrs
    ])


@app.route("/tv/api/dvrs/<int:dvr_id>/live/<int:canal>/preparar")
@requer_tv_token
def tv_api_preparar_live(dvr_id, canal):
    usuario = request.tv_usuario
    if not dvr_acessivel_tv(request.tv_dispositivo["id"], dvr_id) or not papel_pode(usuario["papel"], "live"):
        return jsonify({"erro": "acesso negado"}), 403
    qualidade = request.args.get("qualidade", "extra")
    conn = get_conn()
    dvr = conn.execute("SELECT * FROM dvrs WHERE id = ?", (dvr_id,)).fetchone()
    conn.close()
    if not dvr:
        return jsonify({"erro": "não encontrado"}), 404
    try:
        path_hls = _preparar_live(dvr, canal, qualidade)
    except (mediamtx.MediaMtxError, DahuaError) as exc:
        return jsonify({"erro": str(exc)}), 502
    return jsonify({"path_hls": path_hls, "url_hls": url_for("live_hls_proxy", subpath=path_hls.split("/live-hls/")[1], _external=True)})


@app.route("/tv/api/mosaico")
@requer_tv_token
def tv_api_mosaico_listar():
    """Canais que essa TV mostra em mosaico (tela com várias câmeras ao
    mesmo tempo) -- pode ter sido configurado tanto no app (que salva
    aqui via POST) quanto por um admin direto no NeuraSeg."""
    conn = get_conn()
    linhas = conn.execute(
        """SELECT m.dvr_id, m.canal, d.nome AS dvr_nome
           FROM tv_mosaico_canais m JOIN dvrs d ON d.id = m.dvr_id
           WHERE m.dispositivo_id = ? ORDER BY m.ordem""",
        (request.tv_dispositivo["id"],),
    ).fetchall()
    conn.close()
    return jsonify([
        {"dvrId": r["dvr_id"], "canal": r["canal"], "titulo": f"{r['dvr_nome']} — Canal {r['canal']}"}
        for r in linhas
    ])


@app.route("/tv/api/mosaico", methods=["POST"])
@requer_tv_token
def tv_api_mosaico_salvar():
    """O próprio app de TV chama isso quando a pessoa monta o mosaico
    direto nela -- assim fica salvo pra próxima vez, e também visível
    pra editar depois pelo NeuraSeg."""
    dispositivo_id = request.tv_dispositivo["id"]
    dados = request.get_json(silent=True) or {}
    canais = dados.get("canais") or []
    conn = get_conn()
    conn.execute("DELETE FROM tv_mosaico_canais WHERE dispositivo_id = ?", (dispositivo_id,))
    ordem = 0
    for item in canais[:4]:  # limite de 4 (grade 2x2) -- TV box fraco (Fire TV Stick etc.) trava com mais que isso
        dvr_id = int(item.get("dvrId", 0))
        canal = int(item.get("canal", 0))
        if not dvr_acessivel_tv(dispositivo_id, dvr_id):
            continue  # ignora silenciosamente -- não deixa salvar canal que essa TV não pode ver
        conn.execute(
            "INSERT OR IGNORE INTO tv_mosaico_canais (dispositivo_id, dvr_id, canal, ordem) VALUES (?, ?, ?, ?)",
            (dispositivo_id, dvr_id, canal, ordem),
        )
        ordem += 1
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# -------------------------------------------------------------- usuários ---

@app.route("/usuarios")
@requer_admin
def usuarios():
    conn = get_conn()
    linhas = conn.execute("SELECT * FROM usuarios ORDER BY nome").fetchall()
    conn.close()
    return render_template("usuarios.html", usuarios=linhas, secao="usuarios")


@app.route("/usuarios/novo", methods=["GET", "POST"])
@requer_admin
def usuario_novo():
    erro = None
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        login_usuario = request.form.get("usuario", "").strip()
        senha = request.form.get("senha", "")
        papel = request.form.get("papel", "operador")
        if papel not in PERMISSOES_PAPEL:
            papel = "operador"
        conn = get_conn()
        try:
            conn.execute(
                "INSERT INTO usuarios (nome, usuario, senha_hash, papel, ativo, criado_em) VALUES (?, ?, ?, ?, 1, ?)",
                (nome, login_usuario, generate_password_hash(senha), papel, datetime.now().isoformat()),
            )
            novo_id = conn.execute("SELECT last_insert_rowid() AS id").fetchone()["id"]
            for dvr_id in request.form.getlist("dvr_id"):
                conn.execute("INSERT INTO usuario_dvrs (usuario_id, dvr_id) VALUES (?, ?)", (novo_id, dvr_id))
            conn.commit()
            conn.close()
            return redirect(url_for("usuarios"))
        except sqlite3.IntegrityError:
            conn.close()
            erro = f'Já existe um usuário com o login "{login_usuario}".'
    conn = get_conn()
    dvrs = conn.execute("SELECT * FROM dvrs ORDER BY cliente, nome").fetchall()
    conn.close()
    return render_template("usuario_form.html", usuario=None, dvrs=dvrs, dvrs_selecionados=set(), erro=erro, secao="usuarios")


@app.route("/usuarios/<int:usuario_id>/editar", methods=["GET", "POST"])
@requer_admin
def usuario_editar(usuario_id):
    conn = get_conn()
    alvo = conn.execute("SELECT * FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
    if not alvo:
        conn.close()
        return "Usuário não encontrado", 404
    erro = None
    if request.method == "POST":
        nome = request.form.get("nome", "").strip()
        papel = request.form.get("papel", "operador")
        if papel not in PERMISSOES_PAPEL:
            papel = "operador"
        nova_senha = request.form.get("senha", "")
        ativo = 1 if request.form.get("ativo") else 0
        if alvo["papel"] == "admin" and papel != "admin":
            total_admins = conn.execute("SELECT COUNT(*) AS n FROM usuarios WHERE papel = 'admin' AND ativo = 1").fetchone()["n"]
            if total_admins <= 1:
                erro = "Esse é o único administrador ativo -- não dá pra tirar o papel de admin dele."
        if not erro:
            if nova_senha:
                conn.execute(
                    "UPDATE usuarios SET nome=?, papel=?, ativo=?, senha_hash=? WHERE id=?",
                    (nome, papel, ativo, generate_password_hash(nova_senha), usuario_id),
                )
            else:
                conn.execute("UPDATE usuarios SET nome=?, papel=?, ativo=? WHERE id=?", (nome, papel, ativo, usuario_id))
            conn.execute("DELETE FROM usuario_dvrs WHERE usuario_id = ?", (usuario_id,))
            for dvr_id in request.form.getlist("dvr_id"):
                conn.execute("INSERT INTO usuario_dvrs (usuario_id, dvr_id) VALUES (?, ?)", (usuario_id, dvr_id))
            conn.commit()
            conn.close()
            return redirect(url_for("usuarios"))
    dvrs = conn.execute("SELECT * FROM dvrs ORDER BY cliente, nome").fetchall()
    selecionados = {r["dvr_id"] for r in conn.execute("SELECT dvr_id FROM usuario_dvrs WHERE usuario_id = ?", (usuario_id,))}
    conn.close()
    return render_template(
        "usuario_form.html", usuario=alvo, dvrs=dvrs, dvrs_selecionados=selecionados, erro=erro, secao="usuarios"
    )


@app.route("/usuarios/<int:usuario_id>/excluir", methods=["POST"])
@requer_admin
def usuario_excluir(usuario_id):
    conn = get_conn()
    alvo = conn.execute("SELECT * FROM usuarios WHERE id = ?", (usuario_id,)).fetchone()
    if alvo and alvo["papel"] == "admin":
        total_admins = conn.execute("SELECT COUNT(*) AS n FROM usuarios WHERE papel = 'admin' AND ativo = 1").fetchone()["n"]
        if total_admins <= 1:
            conn.close()
            return "Esse é o único administrador -- não dá pra excluir.", 400
    conn.execute("DELETE FROM usuarios WHERE id = ?", (usuario_id,))
    conn.execute("DELETE FROM usuario_dvrs WHERE usuario_id = ?", (usuario_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("usuarios"))


init_db()
iniciar_monitoramento_eventos()
iniciar_verificacao_licenca()
iniciar_fila_nuvem()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8100, debug=True)
