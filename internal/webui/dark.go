// Package webui provides shared styling for the demo pages.
package webui

// DarkHead adds responsive, always-dark styling to a page's head.
const DarkHead = `<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<style>
  :root {
    color-scheme: dark;
    --bg: #101524;
    --panel: #192238;
    --text: #ecf1ff;
    --muted: #bbc8e2;
    --line: #566480;
    --accent: #a4bbff;
    font: 1rem/1.5 system-ui, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: clamp(1rem, 5vw, 3rem);
    background: var(--bg);
    color: var(--text);
  }
  main {
    max-width: 32rem;
    margin: clamp(0rem, 6vw, 4rem) auto 0;
    padding: clamp(1.25rem, 5vw, 2.5rem);
    background: var(--panel);
    border: 1px solid var(--line);
    border-radius: 1rem;
    overflow-wrap: anywhere;
  }
  .eyebrow {
    margin: 0 0 .5rem;
    color: var(--accent);
    font-size: .75rem;
    font-weight: 700;
    letter-spacing: .12em;
    text-transform: uppercase;
  }
  h1 { margin: 0; font-size: clamp(1.75rem, 5vw, 2.5rem); line-height: 1.15; }
  .muted, dt { color: var(--muted); }
  .notice {
    padding: .75rem 1rem;
    border-radius: .5rem;
    background: #3b2e16;
    color: #ffe4a0;
  }
  .notice[role="alert"] { background: #472635; color: #ffd1dc; }
  label { display: block; font-weight: 600; }
  input:not([type="hidden"]) {
    display: block;
    width: 100%;
    margin-top: .35rem;
    padding: .65rem .75rem;
    border: 1px solid var(--line);
    border-radius: .5rem;
    background: var(--bg);
    color: var(--text);
    font: inherit;
  }
  :focus-visible { outline: 3px solid var(--accent); outline-offset: 3px; }
  .button {
    display: inline-block;
    padding: .65rem 1rem;
    border: 1px solid transparent;
    border-radius: .5rem;
    background: var(--accent);
    color: var(--bg);
    font: inherit;
    font-weight: 700;
    text-decoration: none;
    cursor: pointer;
  }
  .button:hover { background: #c6d4ff; }
  dl { margin: 1.25rem 0; border-top: 1px solid var(--line); }
  dt { margin-top: .75rem; font-size: .875rem; }
  dd { margin: .15rem 0 0; }
</style>`
