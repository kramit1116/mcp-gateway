// Prepends calls to the table as the server sends them. Without JavaScript the page still shows the calls it was rendered with.
(function () {
  var status = document.getElementById("live");
  var rows = document.getElementById("rows");
  if (!window.EventSource || !rows) { if (status) status.textContent = "Live updates need JavaScript; reload to refresh."; return; }
  function cell(label, text, cls) {
    var s = document.createElement("span"); s.setAttribute("role", "cell"); s.dataset.label = label;
    if (cls) s.className = cls; s.textContent = text; return s;
  }
  function utc(t) { return new Date(t * 1000).toISOString().substr(11, 8); }
  var src = new EventSource("/calls/stream");
  src.onopen = function () { status.textContent = "Live."; };
  src.onerror = function () { status.textContent = "Live feed lost; trying again."; };
  src.addEventListener("call", function (e) {
    var r = JSON.parse(e.data);
    var t = document.querySelector('.tally [data-outcome="' + r.outcome + '"] .n');
    if (t) t.textContent = String(Number(t.textContent) + 1);
    var row = document.createElement("div"); row.className = "row fresh"; row.setAttribute("role", "row");
    row.appendChild(cell("Time (UTC)", utc(r.time)));
    row.appendChild(cell("Who", r.user + " / " + r.agent));
    row.appendChild(cell("Tool", r.tool, "mono"));
    var o = cell("Outcome", ""); var tag = document.createElement("span"); tag.className = "tag " + r.outcome; tag.textContent = r.outcome; o.appendChild(tag); row.appendChild(o);
    row.appendChild(cell("Why", r.reason));
    rows.hidden = false;
    var empty = document.getElementById("empty"); if (empty) empty.hidden = true;
    var head = rows.querySelector(".head");
    if (!head) { head = document.createElement("div"); head.className = "row head"; head.setAttribute("role", "row");
      ["Time (UTC)", "Who", "Tool", "Outcome", "Why"].forEach(function (h) { var s = document.createElement("span"); s.setAttribute("role", "columnheader"); s.textContent = h; head.appendChild(s); });
      rows.appendChild(head); }
    head.insertAdjacentElement("afterend", row);
  });
})();
