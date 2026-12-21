// Home page "What are you holding?" finder: one chip at a time shows the tools tagged with that intent.
const chips = [...document.querySelectorAll(".finder-chip")];
const results = document.getElementById("finder-results");
const status = document.getElementById("finder-status");

function show(intent) {
  let count = 0;
  for (const card of results.querySelectorAll(".card")) {
    const hit = card.dataset.finds.split(" ").includes(intent);
    card.hidden = !hit;
    count += hit;
  }
  results.hidden = false;
  const label = chips.find((c) => c.dataset.intent === intent).textContent.toLowerCase();
  status.textContent = `${count} tools for ${label}`;
}

for (const chip of chips) {
  chip.addEventListener("click", () => {
    const wasOn = chip.getAttribute("aria-pressed") === "true";
    chips.forEach((c) => c.setAttribute("aria-pressed", "false"));
    if (wasOn) {
      results.hidden = true;
      status.textContent = "";
      return;
    }
    chip.setAttribute("aria-pressed", "true");
    show(chip.dataset.intent);
  });
}
