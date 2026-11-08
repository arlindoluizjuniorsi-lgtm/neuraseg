"""Cliente ONVIF (Profile S) pra câmeras IP de terceiros -- expõe os
MESMOS nomes de método que o DahuaClient (checar_online, snapshot,
url_rtsp...) pra encaixar no resto do código sem precisar duplicar
rotas. Funções que não existem no padrão ONVIF básico (storage,
gravações, senha em lote) levantam DahuaError com uma mensagem clara em
vez de travar -- as rotas que já tratam DahuaError absorvem isso
normalmente.

AVISO: não tenho uma câmera ONVIF real pra testar. Implementado seguindo
a especificação Profile S (a mais comum, usada por praticamente toda
câmera IP que anuncia suporte a ONVIF) via a lib onvif-zeep. Pode
precisar de ajuste no primeiro uso real, do mesmo jeito que o cliente
Dahua precisou."""
from __future__ import annotations

from urllib.parse import quote

import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth

from dahua import DahuaError

TIMEOUT_LONGO = 15


class OnvifClient:
    def __init__(self, host: str, porta_http: int, usuario: str, senha: str, porta_rtsp: int = 554):
        self.host = host
        self.porta_http = porta_http
        self.usuario = usuario
        self.senha = senha
        self.porta_rtsp = porta_rtsp
        self._cam = None
        self._perfil_token = None

    def _conectar(self):
        if self._cam:
            return self._cam
        from onvif import ONVIFCamera

        try:
            cam = ONVIFCamera(self.host, self.porta_http, self.usuario, self.senha)
            media = cam.create_media_service()
            perfis = media.GetProfiles()
            if not perfis:
                raise DahuaError("Câmera ONVIF não retornou nenhum perfil de mídia")
            self._perfil_token = perfis[0].token
            self._cam = cam
        except DahuaError:
            raise
        except Exception as exc:
            raise DahuaError(f"Falha ao conectar via ONVIF em {self.host}:{self.porta_http} -- {exc}") from exc
        return self._cam

    def info_sistema(self) -> dict:
        cam = self._conectar()
        try:
            dev = cam.create_devicemgmt_service()
            info = dev.GetDeviceInformation()
            return {
                "Manufacturer": getattr(info, "Manufacturer", "?"),
                "Model": getattr(info, "Model", "?"),
                "SerialNumber": getattr(info, "SerialNumber", "?"),
            }
        except Exception as exc:
            raise DahuaError(f"Falha ao ler informações do dispositivo: {exc}") from exc

    def checar_online(self) -> tuple[bool, str]:
        try:
            info = self.info_sistema()
            return True, f"{info.get('Manufacturer', '?')} {info.get('Model', '?')}"
        except DahuaError as exc:
            return False, str(exc)

    def hora_atual(self):
        return None

    def status_storage(self):
        raise DahuaError("Dispositivos ONVIF não expõem status de armazenamento por esse padrão")

    def snapshot(self, canal: int = 1) -> bytes:
        cam = self._conectar()
        media = cam.create_media_service()
        try:
            uri_obj = media.GetSnapshotUri({"ProfileToken": self._perfil_token})
            url = uri_obj.Uri
        except Exception as exc:
            raise DahuaError(f"Câmera não suporta snapshot via ONVIF: {exc}") from exc
        ultimo_erro = None
        for auth in (HTTPDigestAuth(self.usuario, self.senha), HTTPBasicAuth(self.usuario, self.senha)):
            try:
                resp = requests.get(url, auth=auth, timeout=TIMEOUT_LONGO)
            except requests.RequestException as exc:
                raise DahuaError(f"Falha ao baixar snapshot: {exc}") from exc
            if resp.status_code == 401:
                ultimo_erro = DahuaError("Usuário/senha rejeitados pela câmera (snapshot)")
                continue
            if resp.status_code >= 400:
                raise DahuaError(f"Câmera respondeu {resp.status_code} no snapshot")
            return resp.content
        raise ultimo_erro or DahuaError("Falha desconhecida no snapshot ONVIF")

    def reboot(self) -> None:
        cam = self._conectar()
        try:
            dev = cam.create_devicemgmt_service()
            dev.SystemReboot()
        except Exception as exc:
            raise DahuaError(f"Falha ao reiniciar via ONVIF: {exc}") from exc

    def url_rtsp(self, canal: int = 1, subtipo: int = 0) -> str:
        cam = self._conectar()
        media = cam.create_media_service()
        try:
            uri_obj = media.GetStreamUri({
                "StreamSetup": {"Stream": "RTP-Unicast", "Transport": {"Protocol": "RTSP"}},
                "ProfileToken": self._perfil_token,
            })
            url = uri_obj.Uri
        except Exception as exc:
            raise DahuaError(f"Falha ao obter URL de vídeo via ONVIF: {exc}") from exc
        # a maioria das câmeras devolve a URL sem usuário/senha embutido
        # -- injeta aqui, igual fazemos pro Dahua.
        esquema, resto = url.split("://", 1)
        if "@" not in resto:
            usuario = quote(self.usuario, safe="")
            senha = quote(self.senha, safe="")
            url = f"{esquema}://{usuario}:{senha}@{resto}"
        return url

    def url_rtsp_playback(self, canal, inicio, fim, subtipo: int = 0):
        raise DahuaError("Reprodução de gravações não é suportada via ONVIF básico (precisaria do perfil opcional de Replay)")

    def listar_gravacoes(self, canal, inicio, fim):
        raise DahuaError("Busca de gravações não é suportada via ONVIF básico (precisaria do perfil opcional de Replay)")

    def trocar_senha(self, usuario_alvo: str, nova_senha: str) -> None:
        raise DahuaError("Troca de senha via ONVIF ainda não implementada")

    def eventos_stream(self):
        raise DahuaError("Eventos via ONVIF (pull-point) ainda não implementados")
        yield  # noqa -- mantém isso como generator, mesmo sem nunca rodar

    def baixar_arquivo(self, caminho_remoto: str):
        raise DahuaError("Download de arquivo original não se aplica a dispositivos ONVIF")
