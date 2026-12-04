# Caddyfile parser corpus (C-03)

Twenty real-world Caddyfile **patterns**, one per documented feature family:
static sites, `reverse_proxy`, balancing and health checks, `handle`/`route`,
named and inline matchers, rewrites and redirects, placeholders, `encode` and
`header`, the three `tls` forms, global options, heredocs, quoted arguments and
multi-site blocks.

They are written for this repository from the public Caddy documentation
(<https://caddyserver.com/docs/caddyfile/directives> and
<https://caddyserver.com/docs/caddyfile/options>); no third-party configuration
is copied verbatim. The parser test
`the_public_corpus_parses_with_line_and_column` in
`eqproxy-config/src/import/caddy.rs` reads every `*.caddyfile` here, lexes and
parses it, and checks that every token points at a real `line:column` in the
source. Conversion is deliberately not asserted: several files exercise
directives that the importer classifies as review/rejected (C-08…C-12).
