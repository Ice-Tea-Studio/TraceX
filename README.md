# TraceX

Desktop information-collection workstation for Windows. Built with Rust and egui.

TraceX gathers public network, forge, document, and identity signals into one fixed window. Use it only against targets you are authorized to examine.

**Repository:** [Ice-Tea-Studio/TraceX](https://github.com/Ice-Tea-Studio/TraceX)

## Requirements

- Windows 10/11 x64
- [Rust](https://rustup.rs/) stable (edition 2021)

## Build

```bash
cargo run --release
cargo test
```

Window size is fixed at **1024×560** (not resizable).

## Modules

| Module | What it does |
|--------|----------------|
| WHOIS | RDAP lookup with WHOIS fallback |
| ASN / IP Intel | Network, ASN, and org via RDAP |
| DNS | A / AAAA / CNAME / MX / NS / TXT / SOA / PTR |
| TLS | Live handshake leaf and chain |
| Subdomain | Certificate Transparency (crt.sh) |
| Port Scanner | TCP connect with presets and custom ranges |
| Traceroute | ICMP hops and RTT |
| Host Pivot | Same-IP / same-certificate neighbors |
| Site Fingerprint | Redirects, headers, CDN / WAF hints |
| Git Identity | Commit identity, timezone, work patterns |
| Identity Pivot | Email / name / login → accounts, repos, orgs |
| Mail Intel | MX, SPF, DKIM, DMARC, MTA-STS / TLS-RPT / BIMI |
| Org Footprint | Broad public org / domain footprint |
| Doc Meta | Public PDF / HTML metadata and path clues |
| Public Paths | robots.txt, sitemap, common public paths |
| Tech Surface | Scripts, styles, cookies, stack clues |
| Geo Path | Host / IP / URL path → geo and ASN context |
| Mention Search | Person / org / email across public sources |

Each module can export its report as JSON.

## Project layout

```
assets/fonts/     Inter UI font
assets/icons/     Module icons
assets/locales/   UI strings (en-US)
assets/sounds/    UI sounds
src/              App shell and module engines
```

User-facing text goes through locale keys in `assets/locales/en-US.json`.

## Attribution

- Icons: Lucide derivatives — [`assets/icons/NOTICE.txt`](assets/icons/NOTICE.txt)
- Font: Inter — [`assets/fonts/NOTICE.txt`](assets/fonts/NOTICE.txt)

## License

MIT. See [`LICENSE`](LICENSE).
