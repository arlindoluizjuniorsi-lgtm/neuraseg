import os

from server import app

if __name__ == "__main__":
    from waitress import serve

    # 127.0.0.1 por padrão -- na instalação atual (bare-metal + nginx na
    # frente) é assim que tem que ser, o Flask nunca fica exposto direto.
    # No instalador Docker isso vira 0.0.0.0 via NEURASEG_BIND_HOST, porque
    # dentro de um container o "localhost" não é alcançável por fora --
    # o próprio Docker cuida de expor só a porta publicada no compose.
    host = os.environ.get("NEURASEG_BIND_HOST", "127.0.0.1")

    # Threads padrão do waitress é só 4 -- suficiente pra uso administrativo
    # normal, mas CADA segmento/playlist HLS que qualquer espectador (web,
    # mosaico, futuro app de TV) pede passa pelo proxy /live-hls, que é uma
    # rota Flask comum. Com só 4 threads, a partir de ~4 pedidos
    # simultâneos tudo fica na fila -- é o gargalo real antes de qualquer
    # limite do MediaMTX. É E/S (repassa bytes do MediaMTX), não CPU, então
    # dá pra subir bastante sem custo real de memória/CPU.
    serve(app, host=host, port=8100, threads=128, connection_limit=512)
