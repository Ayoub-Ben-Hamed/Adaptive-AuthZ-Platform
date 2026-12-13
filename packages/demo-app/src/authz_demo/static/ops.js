// Ops console live feed: appends each WebSocket message to the terminal block. Text only (textContent).
(function () {
  "use strict";
  const feed = document.getElementById("feed");
  if (!feed) return;
  const append = (line) => {
    feed.textContent += line + "\n";
    feed.scrollTop = feed.scrollHeight;
  };
  const ws = new WebSocket(location.origin.replace(/^http/, "ws") + "/ops/console/feed");
  ws.onmessage = (e) => append(e.data);
  ws.onclose = (e) => append("closed (" + e.code + ")");
})();
