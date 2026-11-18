# Changelog

## 0.1.0-beta.1 (2026-11-18)

First beta. Source-available under the Business Source License 1.1.

**Included:** crash-safe storage (WAL, B+Tree), SQL with joins, transactions, AUTOINCREMENT, secondary and
UNIQUE indexes, ALTER-style changes (add/rename/drop column, rename table), HTTP/JSON API with API keys and
row-level security, user accounts and sessions, backups and integrity check, native HTTPS (TLS 1.2/1.3,
certificate reload), outbound TLS tunnel + relay (also over port 443), public page per database, ZikriyonDB
Studio (spreadsheet-like web app at /studio), cloud control plane (invitation keys), Debian packages and
signed APT repository, JS and PHP clients.

**Status: beta.** Fine for your own websites and apps, with regular backups. Do not use it as the only copy of
data you cannot recreate.

**Before 1.0:** crash/fuzz and large-data testing, VACUUM, independent security review, documentation site,
foreign keys, column type changes, public sign-up and billing for the cloud service.
