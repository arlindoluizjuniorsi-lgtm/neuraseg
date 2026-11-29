"""Ponte com o MediaMTX, que roda como serviço separado nesta mesma
máquina e faz o trabalho pesado de pegar o stream RTSP do DVR e
converter pra HLS (que todo navegador entende, diferente de RTSP).

O NeuraSeg fala com a API HTTP do MediaMTX (porta 9997) só pra registrar
dinamicamente cada canal como um "path" na hora em que alguém abre o live
view -- não precisamos editar o arquivo de config a cada DVR novo.

Os endereços são configuráveis via .env (MEDIAMTX_API_URL/MEDIAMTX_HLS_URL)
pro caso do instalador Docker, onde o MediaMTX roda num container à parte
e é alcançado pelo nome do serviço, não por 127.0.0.1. Na instalação
atual (tudo no mesmo host) o padrão de sempre continua valendo."""
import os

import requests

API_BASE_URL = os.environ.get("MEDIAMTX_API_URL", "http://127.0.0.1:9997")
HLS_BASE_URL = os.environ.get("MEDIAMTX_HLS_URL", "http://127.0.0.1:8888")


class MediaMtxError(Exception):
    pass


def garantir_path(nome: str, url_rtsp: str) -> None:
    """Cria o path se não existir; se já existir, atualiza a fonte (o DVR
    pode ter mudado de IP/senha desde a última vez). Idempotente -- pode
    chamar toda vez que alguém abre o live view, sem custo."""
    config = {
        "source": url_rtsp,
        "sourceOnDemand": True,
        "sourceOnDemandStartTimeout": "10s",
        "sourceOnDemandCloseAfter": "30s",
        # Força TCP em vez de UDP pro RTP/RTCP: quando o DVR está atrás da
        # ponte VPN (netsh portproxy), só a porta TCP é redirecionada --
        # UDP não tem como ser relayado do mesmo jeito, e o stream nunca
        # chegaria.
        "rtspTransport": "tcp",
    }
    try:
        resp = requests.post(f"{API_BASE_URL}/v3/config/paths/add/{nome}", json=config, timeout=5)
        if resp.status_code == 400:
            # já existe -- atualiza em vez de criar
            resp = requests.patch(f"{API_BASE_URL}/v3/config/paths/patch/{nome}", json=config, timeout=5)
        if resp.status_code >= 400:
            raise MediaMtxError(f"MediaMTX respondeu {resp.status_code}: {resp.text}")
    except requests.RequestException as exc:
        raise MediaMtxError(f"Não consegui falar com o MediaMTX (serviço rodando?): {exc}") from exc
