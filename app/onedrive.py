"""
Integração com o OneDrive (Microsoft Graph) -- cada DVR pode linkar a
conta pessoal do próprio cliente, pra onde vão os clipes de movimento
classificados como pessoa/veículo (ou o que o cliente escolher mandar).

Fluxo (OAuth2 "authorization code", delegado, conta pessoal ou
corporativa -- authority "common" aceita os dois):
  1. url_autorizacao() -> manda o cliente logar na Microsoft.
  2. trocar_codigo_por_token() -> troca o "code" do callback por um
     access_token (curto, ~1h) + refresh_token (longo).
  3. Antes de cada upload, access_token_valido() garante um token fresco,
     renovando com renovar_token() se precisar -- quem chama é
     responsável por persistir o resultado (esse módulo não mexe em
     banco, só fala com a Microsoft).

Exige NEURASEG_ONEDRIVE_CLIENT_ID e NEURASEG_ONEDRIVE_CLIENT_SECRET no
.env (de um "App registration" no Azure AD -- ver instruções passadas
pro Arlindo). Sem isso, client_configurado() volta False e a integração
fica desligada sem quebrar o resto do NeuraSeg.
"""
from __future__ import annotations

import os
import urllib.parse
from datetime import datetime, timedelta

import requests

AUTORIZACAO_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
GRAPH_URL = "https://graph.microsoft.com/v1.0"

# offline_access -> dá o refresh_token. Files.ReadWrite -> criar/ler
# arquivos no OneDrive do próprio usuário logado. User.Read -> só pra
# mostrar o nome/e-mail da conta linkada na tela de configuração.
ESCOPOS = "offline_access Files.ReadWrite User.Read"

TIMEOUT = 20


class OneDriveError(Exception):
    pass


def client_id() -> str | None:
    return os.environ.get("NEURASEG_ONEDRIVE_CLIENT_ID", "").strip() or None


def client_secret() -> str | None:
    return os.environ.get("NEURASEG_ONEDRIVE_CLIENT_SECRET", "").strip() or None


def client_configurado() -> bool:
    return bool(client_id() and client_secret())


def url_autorizacao(redirect_uri: str, state: str) -> str:
    params = {
        "client_id": client_id(),
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "response_mode": "query",
        "scope": ESCOPOS,
        "state": state,
    }
    return f"{AUTORIZACAO_URL}?{urllib.parse.urlencode(params)}"


def _post_token(dados: dict) -> dict:
    dados = {**dados, "client_id": client_id(), "client_secret": client_secret()}
    try:
        resp = requests.post(TOKEN_URL, data=dados, timeout=TIMEOUT)
    except requests.RequestException as exc:
        raise OneDriveError(f"Falha de conexão com a Microsoft: {exc}") from exc
    corpo = resp.json() if resp.content else {}
    if resp.status_code >= 400:
        descricao = corpo.get("error_description") or corpo.get("error") or resp.text
        raise OneDriveError(f"Microsoft recusou o token: {descricao}")
    return corpo


def trocar_codigo_por_token(code: str, redirect_uri: str) -> dict:
    """Troca o código do callback por access_token + refresh_token.
    Retorna um dict pronto pra guardar: access_token, refresh_token,
    expira_em (ISO)."""
    corpo = _post_token({
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "scope": ESCOPOS,
    })
    return _normalizar_resposta_token(corpo)


def renovar_token(refresh_token: str) -> dict:
    corpo = _post_token({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": ESCOPOS,
    })
    return _normalizar_resposta_token(corpo)


def _normalizar_resposta_token(corpo: dict) -> dict:
    expira_em = datetime.now() + timedelta(seconds=int(corpo.get("expires_in", 3600)) - 60)
    return {
        "access_token": corpo["access_token"],
        # A Microsoft só manda um novo refresh_token às vezes -- quando
        # não manda, o antigo continua valendo e quem chama deve manter o
        # que já tinha salvo.
        "refresh_token": corpo.get("refresh_token"),
        "expira_em": expira_em.isoformat(),
    }


def _cabecalho(access_token: str) -> dict:
    return {"Authorization": f"Bearer {access_token}"}


def info_usuario(access_token: str) -> dict:
    resp = requests.get(f"{GRAPH_URL}/me", headers=_cabecalho(access_token), timeout=TIMEOUT)
    if resp.status_code >= 400:
        raise OneDriveError(f"Não foi possível ler os dados da conta ({resp.status_code})")
    corpo = resp.json()
    return {"nome": corpo.get("displayName"), "email": corpo.get("mail") or corpo.get("userPrincipalName")}


def quota(access_token: str) -> dict:
    resp = requests.get(f"{GRAPH_URL}/me/drive", headers=_cabecalho(access_token), timeout=TIMEOUT)
    if resp.status_code >= 400:
        raise OneDriveError(f"Não foi possível ler a cota do OneDrive ({resp.status_code})")
    q = resp.json().get("quota", {})
    return {"total": q.get("total"), "usado": q.get("used"), "livre": q.get("remaining")}


def _caminho_upload(pasta: str, nome_arquivo: str) -> str:
    pasta_limpa = (pasta or "").strip("/")
    caminho = f"{pasta_limpa}/{nome_arquivo}" if pasta_limpa else nome_arquivo
    return urllib.parse.quote(caminho)


_TAMANHO_PEDACO = 10 * 320 * 1024  # ~3.2MB -- precisa ser múltiplo de 320KiB, exigência do Graph


def enviar_arquivo(access_token: str, pasta: str, nome_arquivo: str, conteudo: bytes) -> dict:
    """Envia um arquivo pro OneDrive via upload session (funciona pra
    qualquer tamanho -- um clipe de 20s em qualidade principal passa fácil
    dos 4MB do upload simples, então sempre usamos sessão em pedaços).
    O Graph cria a pasta de destino sozinho se ela ainda não existir.
    Retorna o item criado (id, size, name) -- usado depois pra conferir
    se o envio chegou inteiro."""
    caminho = _caminho_upload(pasta, nome_arquivo)
    resp = requests.post(
        f"{GRAPH_URL}/me/drive/root:/{caminho}:/createUploadSession",
        headers=_cabecalho(access_token), json={"item": {"@microsoft.graph.conflictBehavior": "replace"}},
        timeout=TIMEOUT,
    )
    if resp.status_code >= 400:
        raise OneDriveError(f"OneDrive recusou abrir a sessão de envio ({resp.status_code}): {resp.text[:300]}")
    upload_url = resp.json()["uploadUrl"]

    total = len(conteudo)
    item = None
    for inicio in range(0, total, _TAMANHO_PEDACO):
        pedaco = conteudo[inicio:inicio + _TAMANHO_PEDACO]
        fim = inicio + len(pedaco) - 1
        # A uploadUrl já vem pré-autenticada (assinada) -- não leva o
        # Authorization: Bearer, só os headers de range do pedaço.
        resp = requests.put(
            upload_url,
            headers={"Content-Length": str(len(pedaco)), "Content-Range": f"bytes {inicio}-{fim}/{total}"},
            data=pedaco, timeout=max(TIMEOUT, 120),
        )
        if resp.status_code >= 400:
            raise OneDriveError(f"OneDrive recusou um pedaço do envio ({resp.status_code}): {resp.text[:300]}")
        if resp.status_code in (200, 201) and resp.content:
            item = resp.json()
    if item is None:
        raise OneDriveError("Envio terminou sem confirmação do item final")
    return item


def obter_item(access_token: str, item_id: str) -> dict:
    """Busca o item de volta no OneDrive -- usado só pra confirmar que o
    envio realmente chegou íntegro (compara o tamanho com o que mandamos)."""
    resp = requests.get(f"{GRAPH_URL}/me/drive/items/{item_id}", headers=_cabecalho(access_token), timeout=TIMEOUT)
    if resp.status_code >= 400:
        raise OneDriveError(f"Não foi possível confirmar o envio ({resp.status_code})")
    return resp.json()
