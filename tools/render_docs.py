#!/usr/bin/env python3
"""
render_docs.py - regenerate the self-contained HTML renderings of the TA's
Markdown docs (README.md, docs/data-contract.md, soar_apps/README.md and
tools/es-premier-runbook.md, each next to its .md). Never edit the .html by hand: change the .md and run

    python3 tools/render_docs.py           # write both
    python3 tools/render_docs.py --check   # exit 1 if either is stale

Needs Python-Markdown (pip install markdown). Inline CSS, no external assets,
light and dark themes. Dev-only: tools/ is never packaged.
"""
import html
import io
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = [(md, md[:-3] + '.html') for md in (
    'README.md',
    os.path.join('docs', 'data-contract.md'),
    os.path.join('soar_apps', 'README.md'),
    os.path.join('tools', 'es-premier-runbook.md'),
)]

HEAD = '''<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>
:root {
  --bg: #ffffff; --fg: #1c1e21; --muted: #5c6370; --border: #d7dae0;
  --code-bg: #f5f6f8; --accent: #0b5fff; --thead: #f0f2f5;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #14161a; --fg: #e4e6eb; --muted: #9aa0a6; --border: #333740;
    --code-bg: #1c1f24; --accent: #5b9bff; --thead: #1f232a;
  }
}
:root[data-theme="dark"] {
  --bg: #14161a; --fg: #e4e6eb; --muted: #9aa0a6; --border: #333740;
  --code-bg: #1c1f24; --accent: #5b9bff; --thead: #1f232a;
}
* { box-sizing: border-box; }
body {
  background: var(--bg); color: var(--fg); margin: 0;
  font: 16px/1.65 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  padding: 2.5rem 1rem 5rem;
}
main { max-width: 62rem; margin: 0 auto; }
h1, h2, h3, h4 { line-height: 1.25; margin: 2.2rem 0 .85rem; font-weight: 650; }
h1 { font-size: 2rem; margin-top: 0; letter-spacing: -.02em; }
h2 { font-size: 1.45rem; padding-bottom: .35rem; border-bottom: 1px solid var(--border); }
h3 { font-size: 1.15rem; }
p, ul, ol { margin: 0 0 1rem; }
li { margin: .3rem 0; }
a { color: var(--accent); }
hr { border: 0; border-top: 1px solid var(--border); margin: 2.5rem 0; }
code {
  background: var(--code-bg); padding: .15em .4em; border-radius: 4px;
  font: .875em/1.5 ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
  overflow-wrap: anywhere;
}
pre {
  background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px;
  padding: .9rem 1rem; overflow-x: auto; margin: 0 0 1.2rem;
}
pre code { background: none; padding: 0; font-size: .85em; overflow-wrap: normal; }
.table-wrap { overflow-x: auto; margin: 0 0 1.3rem; }
table { border-collapse: collapse; width: 100%%; font-size: .93em; }
th, td { border: 1px solid var(--border); padding: .5rem .7rem; text-align: left; vertical-align: top; }
th { background: var(--thead); font-weight: 620; }
</style>
</head>
<body>
<main>
'''

TAIL = '''
</main>
</body>
</html>
'''


def render(md_text):
    import markdown  # imported here so --help works without it
    body = markdown.markdown(md_text, extensions=['tables', 'fenced_code', 'toc'])
    body = body.replace('<table>', '<div class="table-wrap"><table>').replace('</table>', '</table></div>')
    title = re.search(r'^#\s+(.+)$', md_text, re.M)
    title = re.sub(r'[`*]', '', title.group(1)).strip() if title else 'TA-patchbot'
    return HEAD % {'title': html.escape(title)} + body + TAIL


def main(argv):
    check = '--check' in argv
    stale = []
    for md_rel, html_rel in DOCS:
        with io.open(os.path.join(REPO, md_rel), encoding='utf-8') as handle:
            page = render(handle.read())
        target = os.path.join(REPO, html_rel)
        current = io.open(target, encoding='utf-8').read() if os.path.exists(target) else None
        if check:
            if current != page:
                stale.append(html_rel)
            continue
        with io.open(target, 'w', encoding='utf-8') as handle:
            handle.write(page)
        print('wrote', html_rel)
    if stale:
        print('stale:', ', '.join(stale))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
