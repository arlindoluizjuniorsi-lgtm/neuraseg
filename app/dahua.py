"""
Cliente HTTP pra API CGI da Dahua -- a mesma API usada por DVR/XVR
Intelbras (MHDX, iMHDX), que são OEM Dahua por baixo.

Documentação de referência: "Dahua HTTP API" (CGI), amplamente usada
por integradores. Cobrimos aqui só o subconjunto que o NeuraSeg precisa:
status do sistema, storage (HD), hora, snapshot, reboot e montagem de
URL RTSP.

Autenticação: os DVRs mais antigos aceitam Basic; os mais novos exigem
Digest. Tentamos Digest primeiro (padrão de fábrica) e caímos pra Basic
se a resposta não for 2xx -- sem precisar o usuário nos dizer qual é.
"""
from __future__ import annotations

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth

TIMEOUT_CURTO = 6   # pra checagem de status/online -- não pode travar o dashboard
TIMEOUT_LONGO = 15  # pra snapshot/storage, que podem demorar um pouco mais


class DahuaError(Exception):
    pass


class DahuaClient:
    def __init__(self, host: str, porta_http: int, usuario: str, senha: str, porta_rtsp: int = 554, usar_https: bool = False):
        self.host = host
        self.porta_http = porta_http
        self.porta_rtsp = porta_rtsp
        self.usuario = usuario
        self.senha = senha
        esquema = "https" if usar_https else "http"
        self.base_url = f"{esquema}://{host}:{porta_http}"

    def _get(self, caminho: str, params: dict | None = None, timeout: int = TIMEOUT_CURTO, stream: bool = False):
        url = f"{self.base_url}{caminho}"
        ultimo_erro = None
        # Só alterna Digest/Basic quando o DVR responde e rejeita a senha
        # (401) -- se a conexão em si falhar (timeout, recusada...), repetir
        # com outro esquema de auth não vai ajudar, só dobra a espera.
        for auth in (HTTPDigestAuth(self.usuario, self.senha), HTTPBasicAuth(self.usuario, self.senha)):
            try:
                resp = requests.get(url, params=params, auth=auth, timeout=timeout, stream=stream)
            except requests.RequestException as exc:
                raise DahuaError(f"Falha de conexão com {self.host}:{self.porta_http} -- {exc}") from exc
            if resp.status_code == 401:
                ultimo_erro = DahuaError(f"Usuário/senha rejeitados pelo DVR ({url})")
                continue
            if resp.status_code >= 400:
                raise DahuaError(f"DVR respondeu {resp.status_code} em {caminho}")
            return resp
        raise ultimo_erro or DahuaError("Falha desconhecida ao falar com o DVR")

    @staticmethod
    def _parse_kv(texto: str) -> dict:
        """As respostas CGI da Dahua vêm em texto 'chave.sub=valor', uma por linha."""
        dados = {}
        for linha in texto.splitlines():
            linha = linha.strip()
            if not linha or "=" not in linha:
                continue
            chave, valor = linha.split("=", 1)
            dados[chave.strip()] = valor.strip()
        return dados

    def info_sistema(self) -> dict:
        """magicBox.cgi?action=getSystemInfo -- modelo, nº de série, versão."""
        resp = self._get("/cgi-bin/magicBox.cgi", params={"action": "getSystemInfo"})
        return self._parse_kv(resp.text)

    def versao_software(self) -> str | None:
        resp = self._get("/cgi-bin/magicBox.cgi", params={"action": "getSoftwareVersion"})
        return self._parse_kv(resp.text).get("version")

    def hora_atual(self) -> str | None:
        resp = self._get("/cgi-bin/magicBox.cgi", params={"action": "getCurrentTime"})
        texto = resp.text.strip()
        return texto.split("=", 1)[1].strip() if "=" in texto else None

    def status_storage(self) -> list[dict]:
        """storageDevice.cgi?action=getDeviceAllInfo -- status de cada HD (normal/erro/sem_disco)."""
        resp = self._get("/cgi-bin/storageDevice.cgi", params={"action": "getDeviceAllInfo"})
        dados = self._parse_kv(resp.text)
        discos = {}
        for chave, valor in dados.items():
            # formato: info[0].State, info[0].Capacity, info[0].UsedBytes...
            if not chave.startswith("info["):
                continue
            idx = chave.split("[", 1)[1].split("]", 1)[0]
            campo = chave.split("].", 1)[1] if "]." in chave else chave
            discos.setdefault(idx, {})[campo] = valor
        return list(discos.values())

    def checar_online(self) -> tuple[bool, str]:
        """Checagem rápida e barata de 'o DVR está respondendo?' pro dashboard.
        Retorna (online, detalhe) -- detalhe é o modelo se online, ou o motivo
        da falha se offline."""
        try:
            info = self.info_sistema()
            modelo = info.get("deviceType") or info.get("DeviceType") or "desconhecido"
            return True, modelo
        except DahuaError as exc:
            return False, str(exc)

    def snapshot(self, canal: int = 1) -> bytes:
        """snapshot.cgi -- foto JPEG atual do canal."""
        resp = self._get(
            "/cgi-bin/snapshot.cgi", params={"channel": canal}, timeout=TIMEOUT_LONGO, stream=True
        )
        return resp.content

    def reboot(self) -> None:
        """magicBox.cgi?action=reboot -- reinicia o DVR. Ação destrutiva:
        quem chama tem que confirmar com o usuário antes."""
        self._get("/cgi-bin/magicBox.cgi", params={"action": "reboot"}, timeout=TIMEOUT_LONGO)

    def url_rtsp(self, canal: int = 1, subtipo: int = 0) -> str:
        """Monta a URL RTSP do canal (pro MediaMTX consumir, não pro navegador)."""
        from urllib.parse import quote
        usuario = quote(self.usuario, safe="")
        senha = quote(self.senha, safe="")
        return (
            f"rtsp://{usuario}:{senha}@{self.host}:{self.porta_rtsp}"
            f"/cam/realmonitor?channel={canal}&subtype={subtipo}"
        )
