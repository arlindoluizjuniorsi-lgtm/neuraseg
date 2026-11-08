// Monta um "tile" de câmera ao vivo dentro de um container -- usado pela
// grade por DVR e pelo mosaico multi-DVR. Cada tile pede seu próprio
// path_hls e sobe seu próprio player hls.js, independente dos outros.
function montarTileCamera(container, dvrId, canal, titulo, qualidade) {
  qualidade = qualidade || 'extra';
  var tile = document.createElement('div');
  tile.className = 'tile-camera';
  tile.innerHTML =
    '<video muted playsinline></video>' +
    '<div class="tile-legenda">' + titulo + '</div>' +
    '<div class="tile-msg">Conectando...</div>';
  container.appendChild(tile);

  var video = tile.querySelector('video');
  var msg = tile.querySelector('.tile-msg');

  video.addEventListener('click', function () {
    window.location.href = '/dvrs/' + dvrId + '/live/' + canal + '?qualidade=' + qualidade;
  });

  fetch('/api/dvrs/' + dvrId + '/live/' + canal + '/preparar?qualidade=' + qualidade)
    .then(function (r) { return r.json(); })
    .then(function (d) {
      if (d.erro) { msg.textContent = d.erro; return; }
      if (window.Hls && Hls.isSupported()) {
        var hls = new Hls({ manifestLoadingMaxRetry: 6, manifestLoadingRetryDelay: 1500 });
        hls.loadSource(d.path_hls);
        hls.attachMedia(video);
        hls.on(Hls.Events.MANIFEST_PARSED, function () { msg.style.display = 'none'; video.play(); });
        hls.on(Hls.Events.ERROR, function (event, data) {
          if (data.fatal) msg.textContent = 'erro no stream';
        });
      } else if (video.canPlayType('application/vnd.apple.mpegurl')) {
        video.src = d.path_hls;
        video.addEventListener('loadedmetadata', function () { msg.style.display = 'none'; });
      } else {
        msg.textContent = 'navegador não suporta';
      }
    })
    .catch(function () { msg.textContent = 'falha ao conectar'; });
}
