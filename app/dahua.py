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

import json
import time
from datetime import datetime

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
        """storageDevice.cgi?action=getDeviceAllInfo -- status de cada HD físico
        (normal/erro/sem_disco). Formato real da resposta (varia por firmware,
        esse aqui tem o prefixo 'list.'):
            list.info[0].Name=/dev/sda
            list.info[0].State=Success
            list.info[0].Detail[0].TotalBytes=...
            list.info[0].Detail[0].UsedBytes=...
        Cada disco físico pode aparecer particionado em vários Detail[] --
        somamos tudo pra mostrar a capacidade total do disco."""
        resp = self._get("/cgi-bin/storageDevice.cgi", params={"action": "getDeviceAllInfo"})
        dados = self._parse_kv(resp.text)
        discos = {}
        for chave, valor in dados.items():
            if ".info[" not in chave:
                continue
            resto = chave.split(".info[", 1)[1]
            idx, resto = resto.split("]", 1)
            resto = resto.lstrip(".")
            disco = discos.setdefault(idx, {"total_bytes": 0.0, "usado_bytes": 0.0})
            if resto.startswith("Detail["):
                campo = resto.split("].", 1)[1] if "]." in resto else None
                if campo == "TotalBytes":
                    disco["total_bytes"] += float(valor)
                elif campo == "UsedBytes":
                    disco["usado_bytes"] += float(valor)
            elif resto in ("Name", "State", "HealthDataFlag"):
                disco[resto] = valor
        GB = 1024 ** 3
        return [
            {
                "Name": d.get("Name", "?"),
                "State": d.get("State", "?"),
                "Capacity": f"{d['total_bytes'] / GB:.0f} GB",
                "UsedBytes": f"{d['usado_bytes'] / GB:.0f} GB",
            }
            for d in discos.values()
        ]

    def checar_online(self, tentativas: int = 5) -> tuple[bool, str]:
        """Checagem rápida e barata de 'o DVR está respondendo?' pro dashboard.
        Retorna (online, detalhe) -- detalhe é o modelo se online, ou o motivo
        da falha se offline.

        Faz algumas tentativas antes de declarar offline: em links de VPN
        (ex. WireGuard por trás de rede doméstica), perda de pacote
        intermitente pode derrubar uma única tentativa sem o DVR estar
        realmente fora do ar."""
        erro = ""
        for tentativa in range(tentativas):
            try:
                info = self.info_sistema()
                # O conjunto de campos devolvido varia por modelo/firmware --
                # alguns mandam deviceType, outros só updateSerial (que já
                # identifica o modelo, ex: "iMHDX3004") ou serialNumber.
                modelo = (
                    info.get("deviceType")
                    or info.get("DeviceType")
                    or info.get("updateSerial")
                    or info.get("serialNumber")
                    or "sem identificação do modelo"
                )
                return True, modelo
            except DahuaError as exc:
                erro = str(exc)
                if tentativa < tentativas - 1:
                    time.sleep(1)
        return False, erro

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

    def url_rtsp_playback(self, canal: int, inicio: datetime, fim: datetime, subtipo: int = 0) -> str:
        """Monta a URL RTSP de PLAYBACK (reprodução de gravação) -- igual o
        live, mas o DVR manda o trecho gravado entre inicio e fim em vez do
        que está acontecendo agora."""
        from urllib.parse import quote
        usuario = quote(self.usuario, safe="")
        senha = quote(self.senha, safe="")
        fmt = "%Y_%m_%d_%H_%M_%S"
        return (
            f"rtsp://{usuario}:{senha}@{self.host}:{self.porta_rtsp}"
            f"/cam/playback?channel={canal}&subtype={subtipo}"
            f"&starttime={inicio.strftime(fmt)}&endtime={fim.strftime(fmt)}"
        )

    def listar_gravacoes(self, canal: int, inicio: datetime, fim: datetime) -> list[dict]:
        """Lista os arquivos gravados desse canal no intervalo pedido, usando
        o fluxo stateful do mediaFileFind.cgi da Dahua: cria um "objeto" de
        busca, pede os resultados em páginas, e no final fecha o objeto
        (senão o DVR vai acumulando buscas abertas)."""
        fmt = "%Y-%m-%d %H:%M:%S"
        resp = self._get("/cgi-bin/mediaFileFind.cgi", params={"action": "factory.create"}, timeout=TIMEOUT_LONGO)
        obj = self._parse_kv(resp.text).get("result")
        if not obj:
            raise DahuaError("DVR não retornou um identificador de busca de gravações")
        try:
            self._get(
                "/cgi-bin/mediaFileFind.cgi",
                params={
                    "action": "findFile",
                    "object": obj,
                    "condition.Channel": canal,
                    "condition.StartTime": inicio.strftime(fmt),
                    "condition.EndTime": fim.strftime(fmt),
                    "condition.Types[0]": "dav",
                },
                timeout=TIMEOUT_LONGO,
            )
            arquivos = []
            while True:
                resp = self._get(
                    "/cgi-bin/mediaFileFind.cgi",
                    params={"action": "findNextFile", "object": obj, "count": 100},
                    timeout=TIMEOUT_LONGO,
                )
                dados = self._parse_kv(resp.text)
                found = int(dados.get("found", 0) or 0)
                if found == 0:
                    break
                itens = {}
                for chave, valor in dados.items():
                    if not chave.startswith("items["):
                        continue
                    idx = chave.split("[", 1)[1].split("]", 1)[0]
                    campo = chave.split("].", 1)[1] if "]." in chave else None
                    if campo:
                        itens.setdefault(idx, {})[campo] = valor
                arquivos.extend(itens.values())
                if found < 100:
                    break
            return arquivos
        finally:
            self._get("/cgi-bin/mediaFileFind.cgi", params={"action": "close", "object": obj}, timeout=TIMEOUT_LONGO)
            self._get("/cgi-bin/mediaFileFind.cgi", params={"action": "destroy", "object": obj}, timeout=TIMEOUT_LONGO)

    def eventos_stream(self):
        """Gera eventos em tempo real (movimento, perda de vídeo, HD cheio,
        IVS, facial, placas -- o que o dispositivo suportar) via
        eventManager.cgi?action=attach. É uma conexão HTTP que fica aberta
        pra sempre recebendo blocos de texto conforme os eventos acontecem
        -- quem chama é responsável por reconectar se essa conexão cair."""
        url = f"{self.base_url}/cgi-bin/eventManager.cgi"
        params = {"action": "attach", "codes": "[All]"}
        ultimo_erro = None
        for auth in (HTTPDigestAuth(self.usuario, self.senha), HTTPBasicAuth(self.usuario, self.senha)):
            try:
                resp = requests.get(url, params=params, auth=auth, stream=True, timeout=(10, None))
            except requests.RequestException as exc:
                raise DahuaError(f"Falha de conexão com {self.host}:{self.porta_http} -- {exc}") from exc
            if resp.status_code == 401:
                ultimo_erro = DahuaError("Usuário/senha rejeitados pelo DVR (eventos)")
                continue
            if resp.status_code >= 400:
                raise DahuaError(f"DVR respondeu {resp.status_code} em eventManager.cgi")
            yield from self._ler_eventos(resp.iter_lines())
            return
        raise ultimo_erro or DahuaError("Falha desconhecida ao conectar nos eventos do DVR")

    @staticmethod
    def _ler_eventos(linhas):
        """Interpreta o corpo multipart do eventManager.cgi.

        A maioria dos eventos (VideoMotion, RecordDelete, ...) cabe numa
        linha só: `Code=...;action=...;index=...`. Já os eventos de
        IVS/smart motion que identificam o que apareceu (CrossLineDetection,
        CrossRegionDetection etc.) vêm com um bloco JSON extra
        (`;data={...}`) que CONTINUA nas linhas seguintes até as chaves
        fecharem -- é dentro desse bloco, em `Object.ObjectType`, que o
        aparelho informa "Human" (pessoa) ou "Vehicle"/"Motor" (veículo).
        A versão antiga deste parser olhava só a primeira linha e descartava
        essas continuações, então a classificação nunca chegava a ser lida
        mesmo em aparelhos que já mandavam ela."""
        buffer_json = None
        saldo_chaves = 0
        evento_pendente = None
        for linha_bruta in linhas:
            if not linha_bruta:
                continue
            linha = linha_bruta.decode("utf-8", errors="replace") if isinstance(linha_bruta, bytes) else linha_bruta

            if buffer_json is not None:
                buffer_json.append(linha)
                saldo_chaves += linha.count("{") - linha.count("}")
                if saldo_chaves <= 0:
                    try:
                        evento_pendente["data"] = json.loads("\n".join(buffer_json))
                    except ValueError:
                        pass
                    yield evento_pendente
                    buffer_json = None
                    evento_pendente = None
                continue

            if not linha.startswith("Code="):
                continue
            idx_data = linha.find(";data=")
            parte_campos = linha if idx_data == -1 else linha[:idx_data]
            evento = {}
            for par in parte_campos.split(";"):
                if "=" in par:
                    chave, valor = par.split("=", 1)
                    evento[chave.strip()] = valor.strip()
            if not evento.get("Code"):
                continue
            if idx_data == -1:
                yield evento
                continue
            inicio_json = linha[idx_data + len(";data="):]
            saldo_chaves = inicio_json.count("{") - inicio_json.count("}")
            if saldo_chaves <= 0:
                try:
                    evento["data"] = json.loads(inicio_json)
                except ValueError:
                    pass
                yield evento
            else:
                buffer_json = [inicio_json]
                evento_pendente = evento

    def baixar_arquivo(self, caminho_remoto: str):
        """Baixa o arquivo de gravação original (.dav) via RPC_Loadfile.
        Retorna o response com stream=True -- quem chama itera
        resp.iter_content() e repassa pro navegador sem guardar tudo na
        memória (os arquivos podem ter centenas de MB)."""
        url = f"{self.base_url}/cgi-bin/RPC_Loadfile{caminho_remoto}"
        ultimo_erro = None
        for auth in (HTTPDigestAuth(self.usuario, self.senha), HTTPBasicAuth(self.usuario, self.senha)):
            try:
                resp = requests.get(url, auth=auth, stream=True, timeout=(10, 600))
            except requests.RequestException as exc:
                raise DahuaError(f"Falha de conexão com {self.host}:{self.porta_http} -- {exc}") from exc
            if resp.status_code == 401:
                ultimo_erro = DahuaError("Usuário/senha rejeitados pelo DVR")
                continue
            if resp.status_code >= 400:
                raise DahuaError(f"DVR respondeu {resp.status_code} ao baixar o arquivo")
            return resp
        raise ultimo_erro or DahuaError("Falha desconhecida ao baixar o arquivo")

    def trocar_senha(self, usuario_alvo: str, nova_senha: str) -> None:
        """Troca a senha de uma conta no DVR via userManager.cgi.

        AVISO: essa é a parte menos padronizada da API Dahua -- o formato
        exato varia por versão de firmware (alguns exigem a senha atual
        no pedido, outros uma troca em duas etapas via RPC2/JSON). Testei
        o fluxo abaixo, que é o mais documentado/comum, mas recomendo
        validar numa conta secundária antes de usar na conta principal."""
        resp = self._get(
            "/cgi-bin/userManager.cgi",
            params={
                "action": "modifyPassword",
                "user.Name": usuario_alvo,
                "user.Password": nova_senha,
                "user.PwdModifyType": "Modify",
            },
            timeout=TIMEOUT_LONGO,
        )
        texto = resp.text.strip()
        if texto and "OK" not in texto.upper() and "error" in texto.lower():
            raise DahuaError(f"DVR recusou a troca de senha: {texto}")


# Alguns códigos de evento já dizem o tipo de objeto sem precisar olhar o
# bloco `data` (aparelhos mais novos com "smart motion" embutido, inclusive
# as câmeras IP genéricas baratas vendidas com "detecção de pessoa/veículo").
_CODIGO_PARA_CLASSIFICACAO = {
    "smartmotionhuman": "pessoa",
    "smartmotionvehicle": "veiculo",
}


def classificar_evento(evento: dict) -> str | None:
    """Decide 'pessoa', 'veiculo' ou None (sem classificação do aparelho)
    a partir de um evento já parseado por `DahuaClient._ler_eventos`.

    Olha primeiro o próprio Code (SmartMotionHuman/Vehicle); se não bater,
    procura em data.Object.ObjectType (formato usado pelos eventos de IVS
    como CrossLineDetection/CrossRegionDetection). Retorna None pra
    qualquer coisa genérica (ex: VideoMotion puro) -- aí o evento continua
    sendo registrado, só sem marcação de pessoa/veículo."""
    codigo = (evento.get("Code") or "").strip().lower()
    if codigo in _CODIGO_PARA_CLASSIFICACAO:
        return _CODIGO_PARA_CLASSIFICACAO[codigo]

    dados = evento.get("data")
    if not isinstance(dados, dict):
        return None
    objetos = dados.get("Object")
    if isinstance(objetos, dict):
        objetos = [objetos]
    if not isinstance(objetos, list):
        return None
    for objeto in objetos:
        if not isinstance(objeto, dict):
            continue
        tipo = (objeto.get("ObjectType") or "").strip().lower()
        if not tipo:
            continue
        if "human" in tipo or "person" in tipo or "face" in tipo:
            return "pessoa"
        if "vehicle" in tipo or "motor" in tipo or "car" in tipo or "non_motor" in tipo:
            return "veiculo"
    return None


def escanear_rede(cidr: str, portas=(80, 8080), timeout: float = 1.5) -> list[dict]:
    """Varre uma faixa de IPs (CIDR, ex: 192.168.1.0/24) procurando
    dispositivos Dahua/Intelbras -- manda getSystemInfo sem credencial em
    cada IP:porta candidato; um 401 (pede login) ou 200 já confirma que é
    um desses dispositivos, sem precisar adivinhar senha nenhuma."""
    import concurrent.futures
    import ipaddress

    try:
        rede = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise ValueError(f"Faixa de IP inválida: {exc}") from exc
    if rede.num_addresses > 1024:
        raise ValueError("Faixa grande demais -- use /22 ou menor (até 1024 endereços)")

    alvos = [(str(ip), porta) for ip in rede.hosts() for porta in portas]

    def checar(alvo):
        ip, porta = alvo
        try:
            r = requests.get(
                f"http://{ip}:{porta}/cgi-bin/magicBox.cgi",
                params={"action": "getSystemInfo"},
                timeout=timeout,
            )
        except requests.RequestException:
            return None
        if r.status_code in (200, 401):
            return {"ip": ip, "porta": porta, "precisa_login": r.status_code == 401}
        return None

    encontrados = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as executor:
        for resultado in executor.map(checar, alvos):
            if resultado:
                encontrados.append(resultado)
    return encontrados
