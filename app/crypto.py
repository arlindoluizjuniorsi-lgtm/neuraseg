"""Criptografia das senhas de DVR guardadas no banco. Usa Fernet
(AES-128 + HMAC) com uma chave fixa guardada no .env -- nunca gerada na
hora, senão toda senha salva antes de um restart vira ilegível."""
import os

from cryptography.fernet import Fernet, InvalidToken

_chave = os.environ.get("NEURASEG_FERNET_KEY")
if not _chave:
    raise RuntimeError(
        "NEURASEG_FERNET_KEY não definida no .env -- gere uma com "
        "`python3 -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\"` "
        "e coloque no .env. Sem isso as senhas de DVR não podem ser guardadas."
    )
_fernet = Fernet(_chave.encode())


def cifrar(texto_plano: str) -> str:
    return _fernet.encrypt(texto_plano.encode()).decode()


def decifrar(texto_cifrado: str) -> str:
    try:
        return _fernet.decrypt(texto_cifrado.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("Não foi possível decifrar a senha -- chave NEURASEG_FERNET_KEY mudou?") from exc
