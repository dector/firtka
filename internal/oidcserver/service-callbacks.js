for (const fields of document.querySelectorAll("[data-callback-fields]")) {
  const origins = fields.querySelector("textarea");
  const rules = fields.querySelector("[data-callback-rules]");
  const blankRule = fields.querySelector("[data-blank-callback]");
  const add = fields.querySelector("[data-add-callback]");

  function refreshRules() {
    const listed = new Set(origins.value.split("\n").map(line => line.trim()).filter(Boolean));
    const rows = rules.querySelectorAll("[data-callback-rule]");
    for (const row of rows) {
      const target = row.querySelector("select");
      const selected = target.value;
      target.replaceChildren(new Option("All origins", ""));
      for (const origin of listed) {
        target.add(new Option(origin, origin));
      }
      if (selected && !listed.has(selected)) {
        target.add(new Option(`${selected} (not listed)`, selected));
      }
      target.value = selected;
      const remove = row.querySelector("[data-remove-callback]");
      remove.hidden = false;
      remove.disabled = rows.length === 1;
    }
  }

  origins.addEventListener("input", refreshRules);
  add.addEventListener("click", () => {
    rules.append(blankRule.content.cloneNode(true));
    refreshRules();
    rules.lastElementChild.querySelector("select").focus();
  });
  rules.addEventListener("click", event => {
    const remove = event.target.closest("[data-remove-callback]");
    if (!remove || remove.disabled) return;
    remove.closest("[data-callback-rule]").remove();
    refreshRules();
    add.focus();
  });
  add.hidden = false;
  refreshRules();
}
