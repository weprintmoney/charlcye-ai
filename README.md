# charlcye.ai

Source for [charlcye.ai](https://charlcye.ai) — a single-page site
for [Charlcye Mitchell](https://linkedin.com/in/camitchell).

Static HTML + CSS. No build step. Deploys to Cloudflare Pages.

## Local preview

```bash
python3 -m http.server 8000
# or
npx serve .
```

Then open `http://localhost:8000`.

## Deploy

Wired to Cloudflare Pages, connected to the `main` branch of this repo.
Every push to `main` triggers a deploy at
[pages.dev](https://dash.cloudflare.com/) and updates `charlcye.ai`.

## Structure

- `index.html` — the entire site
- `styles.css` — one stylesheet
- `favicon.svg` — inline SVG favicon
- `ai-adoption/` — the leadership program page
- `what-is-a-context-repository/` — plain-English starter page for executives
- `side-projects/` — personal projects, linked only from the homepage footer
- `writing/` — the papers, one folder per paper (static HTML, shared stylesheet)
- `ai-data-stack/` — the AI data stack builder (`data.json` holds the map; `cves.json` is generated)
- `tools/ai-data-stack/build_cves.py` — rebuilds `cves.json` from the NVD and the CISA KEV catalog
- `funding-signal/` — weekly funding signal pages and feed (generated, static HTML)
- `lightshow/` — program and cast for the Christmas light show
- `agents-club/`, `corporate-finance/`, `job-hunt/`, `pashmaloo/` — short personal pages
- `_redirects` — Cloudflare Pages redirect rules (`www` → apex, plus short links such as `/nyc`)

## Contact

- LinkedIn: [linkedin.com/in/camitchell](https://linkedin.com/in/camitchell)
- Email: [hi@charlcye.ai](mailto:hi@charlcye.ai)
