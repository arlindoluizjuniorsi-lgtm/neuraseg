from server import app

if __name__ == "__main__":
    from waitress import serve

    # Threads padrão do waitress é só 4 -- suficiente pra uso administrativo
    # normal, mas CADA segmento/playlist HLS que qualquer espectador (web,
    # mosaico, futuro app de TV) pede passa pelo proxy /live-hls, que é uma
    # rota Flask comum. Com só 4 threads, a partir de ~4 pedidos
    # simultâneos tudo fica na fila -- é o gargalo real antes de qualquer
    # limite do MediaMTX. É E/S (repassa bytes do MediaMTX), não CPU, então
    # dá pra subir bastante sem custo real de memória/CPU.
    serve(app, host="127.0.0.1", port=8100, threads=128, connection_limit=512)
