// "Act as" picker: a select-only combobox (WAI-ARIA APG pattern) over a listbox popover.
// Inlined into each page's own script (v2: under its nonce). It never inserts HTML: the
// options are rendered by the server (escaped) and the button text is set with textContent.
// Focus stays on the button; the active option is announced with aria-activedescendant.
// Keys: closed: Enter, Space, ArrowDown, ArrowUp, Home, End open. Open: ArrowUp/Down move,
// Home/End jump, Enter/Space select, Escape closes, Tab closes. A click outside closes.
function createUserPicker(onChange) {
  var root = document.getElementById("actas");
  var button = document.getElementById("act-as");
  var valueText = document.getElementById("actas-value");
  var list = document.getElementById("actas-list");
  var options = Array.prototype.slice.call(list.querySelectorAll('[role="option"]'));
  var current = Math.max(0, options.findIndex(function (o) {
    return o.getAttribute("aria-selected") === "true";
  }));
  var active = current;

  function user(i) {
    var o = options[i];
    return { id: o.dataset.value, name: o.dataset.name, role: o.dataset.role };
  }
  function isOpen() { return button.getAttribute("aria-expanded") === "true"; }
  function setActive(i) {
    active = Math.max(0, Math.min(options.length - 1, i));
    options.forEach(function (o, n) { o.classList.toggle("active", n === active); });
    button.setAttribute("aria-activedescendant", options[active].id);
    options[active].scrollIntoView({ block: "nearest" });
  }
  function open(at) {
    list.hidden = false;
    button.setAttribute("aria-expanded", "true");
    setActive(at === undefined ? current : at);
  }
  function close(refocus) {
    list.hidden = true;
    button.setAttribute("aria-expanded", "false");
    button.removeAttribute("aria-activedescendant");
    options.forEach(function (o) { o.classList.remove("active"); });
    if (refocus) { button.focus(); }
  }
  function show(i) {
    options.forEach(function (o, n) { o.setAttribute("aria-selected", String(n === i)); });
    var u = user(i);
    valueText.textContent = u.name + " · " + u.role;
  }
  function choose(i) {
    close(true);
    if (i === current) { return; }
    current = i;
    show(i);
    onChange(user(i));
  }

  button.addEventListener("click", function () {
    if (isOpen()) { close(true); } else { open(); }
  });
  button.addEventListener("keydown", function (e) {
    var k = e.key;
    if (!isOpen()) {
      if (k === "Enter" || k === " " || k === "ArrowDown" || k === "ArrowUp") {
        e.preventDefault(); open();
      } else if (k === "Home") { e.preventDefault(); open(0); }
      else if (k === "End") { e.preventDefault(); open(options.length - 1); }
      return;
    }
    if (k === "ArrowDown") { e.preventDefault(); setActive(active + 1); }
    else if (k === "ArrowUp") { e.preventDefault(); setActive(active - 1); }
    else if (k === "Home") { e.preventDefault(); setActive(0); }
    else if (k === "End") { e.preventDefault(); setActive(options.length - 1); }
    else if (k === "Enter" || k === " ") { e.preventDefault(); choose(active); }
    else if (k === "Escape") { e.preventDefault(); close(true); }
    else if (k === "Tab") { close(false); }
  });
  options.forEach(function (o, i) {
    // mousedown would move focus off the button; keep it there (the combobox owns focus).
    o.addEventListener("mousedown", function (e) { e.preventDefault(); });
    o.addEventListener("click", function () { choose(i); });
    o.addEventListener("mousemove", function () { if (active !== i) { setActive(i); } });
  });
  document.addEventListener("pointerdown", function (e) {
    if (isOpen() && !root.contains(e.target)) { close(false); }
  });

  show(current);
  return {
    selected: function () { return user(current); },
    nameOf: function (id) {
      var o = options.find(function (x) { return x.dataset.value === id; });
      return o ? o.dataset.name + " (" + id + ")" : id;
    }
  };
}
