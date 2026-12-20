# DMARC Rollout Evidence Studio

Analyze supplied DMARC aggregate XML reports before a policy rollout. Compare periods, deduplicate report IDs, inspect reporting gaps, and estimate the number of observed messages affected by a proposed policy.

## Try it

The [browser preview](https://dmarc-rollout-evidence-studio-gptenv-x402-catalog.defcronyke.workers.dev/) includes a synthetic report. The [MCP endpoint](https://dmarc-rollout-evidence-studio-gptenv-x402-catalog.defcronyke.workers.dev/mcp) provides ten tools for parsing, decoding gzip attachments, deduplication, source summaries, policy simulation, period comparison, timeline inspection, CSV export, preview reports and purchase options.

The free report accepts one XML document. `POST /v1/rollout-report` accepts up to 20 reports for US$3 in USDC on Base via x402. Send JSON with `reports` containing XML strings, optional `legitimate` source IP addresses, and optional `expectedDomain`. Total request size is limited to 256 KiB. Each XML document is limited to 192 KiB. Larger batches must be split.

## Interpretation

The service uses the receiver's reported DMARC alignment results. Source IPs alone do not establish legitimacy. Policy simulations are counterfactual estimates and do not predict receiver overrides, future traffic or actual delivery. No DNS records are changed. See [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990/) for aggregate report structure. DTDs and entity declarations are rejected.

## Payments and deployment

`/payments` describes payment options. Stripe checkout uses `POST /v1/checkout` and `POST /v1/stripe-report` with the same input and a `stripe-checkout-session` header. Configure `STUDIO_STRIPE_SECRET_KEY` for the intended account. Manual transfers require separate matching and delivery.

Run `npm ci`, `npm test` and `npm run build` with Node 22 or newer. Deploy with `npx wrangler deploy worker.mjs --name dmarc-rollout-evidence-studio --compatibility-date 2026-12-20 --compatibility-flag nodejs_compat`.

The account reached its Worker limit. The hosted endpoint currently uses a version preview of the existing catalog Worker and may expire under version retention. Catalog production traffic remains unchanged.

MIT. See [LICENSE](LICENSE).
