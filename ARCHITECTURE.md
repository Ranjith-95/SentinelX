# Architecture

Browser UI -> FastAPI -> scope validation -> bounded passive web scanner + OpenAPI metadata checks -> heuristic risk scoring -> SQLite persistence -> JSON/PDF export.

## Trust boundaries
- Scanner accepts only localhost and loopback IPs.
- Redirect following is disabled to reduce scope escape risk.
- Crawl is same-origin and capped at 12 pages.
- Cookie values are never persisted in findings.
- No exploit payloads, credential guessing, brute force, or destructive checks.

## Extension roadmap
Authenticated multi-user authorization testing, attack-path graph, and local-model-assisted explanations are future modules, not implemented in this release.
