// incman web UI: live clocks and a notice when another user changed the case.
// The pages work without this script.
(function () {
  "use strict";
  function pad(n) { return (n < 10 ? "0" : "") + n; }
  function fmt(ms) {
    if (ms < 0) ms = 0;
    var s = Math.floor(ms / 1000), d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return (d ? d + "d " : "") + h + "h " + pad(m) + "m " + pad(s % 60) + "s";
  }
  function tick() {
    var now = Date.now();
    document.querySelectorAll("[data-since]").forEach(function (el) {
      el.textContent = fmt(now - Number(el.getAttribute("data-since")));
    });
    var c = document.getElementById("utc-clock");
    if (c) c.textContent = new Date(now).toISOString().slice(0, 19).replace("T", " ") + " UTC";
  }
  tick();
  setInterval(tick, 1000);
  var head = document.querySelector("[data-head-url]");
  if (head) {
    var url = head.getAttribute("data-head-url"), seq = head.getAttribute("data-seq");
    setInterval(function () {
      fetch(url, { credentials: "same-origin", cache: "no-store" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (j) {
        if (j && String(j.seq) !== seq) { document.getElementById("stale").style.display = "block"; }
      }).catch(function () {});
    }, 5000);
  }
})();
