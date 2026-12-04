# Local API v1

The server binds IPv4 loopback `127.0.0.1`, default port `8765`. It uses one worker, with reload and proxy-header trust disabled. The only accepted Host values are `127.0.0.1` and that address followed by the selected port. Missing, duplicate and unexpected Host values receive 400. The service has no application authentication. Loopback is its local network boundary. Shared multi-user hosts, reverse proxies and remote deployments are outside v1 scope.

| Request | Contract |
| --- | --- |
| GET `/healthz` | 200, process liveness only. |
| GET `/v1/runs?limit=25&offset=0` | 200, allowlisted fields and next offset. Page size 1–100 and offset 0–10,000. Records sort by creation time descending, then UUID descending. Concurrent writes can shift an offset page. |
| GET `/v1/runs/{run_id}` | 200 for SUCCESS or PARTIAL after verification, with public run metadata, the manifest and the feature payload digest. |
| GET `/runs/{run_id}` | 200 for a verified offline-style report, with an `X-Content-SHA256` header over the response body. |

Run UUIDs use canonical lowercase version 4 form. An invalid UUID or unsupported query returns 422. An unknown run returns 404. A known queued or running attempt and corrupt evidence return 409. Rejected, failed and timed-out attempts return 410. An oversized report returns 413. An unavailable index returns 503. Unsupported methods return 405. Error responses contain a fixed `detail` code.

The server uses a SQLite connection opened in read-only mode and the Part 12 verified result reader. Startup serves liveness without creating or modifying an index. Listing exposes only public summaries. Documents, schema hashes and result identities are checked before serving a result projection or rendering a report. The API omits claim tokens, raw logs, snapshot device and inode identifiers, and private filesystem paths. The application registers only the read routes above. Swagger, ReDoc and OpenAPI endpoints are disabled. There is no CORS configuration or route accepting target paths, uploads, analysis commands or job changes.

Reports send a CSP with `default-src 'self'`, `object-src 'none'` and `frame-ancestors 'none'`, a fixed stylesheet hash and explicit denials for scripts, base, forms, connections and images. Responses disable caching and MIME sniffing. SHA-256 detects modification within the trusted store.
