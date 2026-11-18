# CHANGES

Everything below is in this ZIP. Nothing else in the workspace was touched, so
`cargo check --workspace`, `cargo test --workspace` and the existing e2e tests
behave as before — plus the new control plane and its tests.

## 1. `crates/zdb-relay/src/relay.rs` — tunnel creation from inside the relay

The relay can now create a tunnel the same way the `add-tunnel` command does,
without shelling out to the CLI.

* `Relay::base_domain(&self) -> String` — the domain devices live under.
* `Relay::list_records(&self) -> Vec<TunnelRecord>` — reads through
  `Directory`, so a change written by another process is picked up without a
  restart.
* `Relay::add_tunnel_auto(&self, subdomain: &str, owner: &str) -> Result<CreatedTunnel, String>`
  — validates the name (3–40 chars, `a-z 0-9 -`, no leading/trailing `-`),
  refuses reserved names, mints a `zk_tun_<64 hex>` token with
  `zdb_server::auth::generate_key("tun")`, stores **only** the SHA-256 hash
  (`hash_key`), appends the record through `Directory::add_record`, and returns
  the token, the public URL and a `zikriyon://link?...` pairing link built with
  the existing `zdb_server::pairing::format_link`.
* New `pub struct CreatedTunnel { token, pair_link, public_url }`.

Defaults match the CLI: `rate_per_sec = 100`, `burst = 200`, `disabled = false`.

Two tests added: `add_tunnel_auto_saves_and_lists`,
`add_tunnel_auto_rejects_bad_names`.

## 2. `crates/zdb-relay/src/config.rs` — the directory can be written to

* `Directory::add_record(&self, record) -> Result<(), String>` — appends one
  record and writes `tunnels.json` atomically (`save_records`), refusing a name
  that is already taken. The in-memory cache is updated in the same step, so the
  next request sees the new tunnel even when the file timestamp has not moved
  (this was the one real trap: relying on the mtime alone can serve a stale
  list for up to one second).
* `Directory::list_all(&self)` — alias of `all()`.
* `Directory::path(&self)` — where the directory file lives.
* Test added: `add_record_writes_and_refuses_duplicates`.

## 3. `crates/zdb-relay/src/control_plane.rs` — new file

A small HTTP/1.1 API on `127.0.0.1:8081`, plain `TcpListener`, no new
dependencies (`serde_json` was already in `zdb-relay`).

| Method | Path | Body | Answer |
| --- | --- | --- | --- |
| `POST` | `/api/v1/tunnels/create` | `{"owner": "...", "subdomain_hint": "..."}` | `201` `{"subdomain","owner","token","public_url","pair_link"}` |
| `GET` | `/api/v1/tunnels/list` | – | `200` `{"base_domain","tunnels":[{"subdomain","owner","active","rate_per_sec"}]}` |
| `GET` | `/health` | – | `200` `{"status":"ok","tunnels_online":N}` |

* Auth: `Authorization: Bearer <ZIKRIYON_MASTER_KEY>`, compared with
  `zdb_server::auth::ct_eq` (constant time). A missing or wrong header is `401`.
* The key is read from `ZIKRIYON_MASTER_KEY` once, at start. When it is unset
  (or empty) the control plane **stays off** and prints one warning; the relay
  otherwise runs exactly as before.
* `subdomain_hint` is sanitised (`My Shop!` → `my-shop`). A free hint is used
  as-is; a taken, reserved or unusable one gets a random suffix
  (`myshop-a1b2`, 4 hex chars), retried up to 10 times.
* Bounds: 64 KiB request cap, 10 s socket timeouts, at most 64 connections
  handled at once.
* Tests added: `test_create_tunnel`, `test_auth_rejected`, `test_list_tunnels`,
  `routing_and_helpers`, `http_roundtrip_over_a_socket` (real socket, real
  HTTP request/response).

Example:

```sh
curl -sS -X POST https://api.zikriyondb.zeaipc.in/api/v1/tunnels/create \
  -H "Authorization: Bearer $ZIKRIYON_MASTER_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"owner":"arman","subdomain_hint":"myshop"}'

curl -sS https://api.zikriyondb.zeaipc.in/api/v1/tunnels/list \
  -H "Authorization: Bearer $ZIKRIYON_MASTER_KEY"
```

## 4. `crates/zdb-relay/src/lib.rs`

`pub mod control_plane;` and the module list in the crate docs.

## 5. `crates/zdb-relay/src/server.rs`

Right after `let relay = Arc::new(...)` in `start_with_tls`, the control plane
starts on a background thread, but only when a master key is configured
(`control_plane::enabled()`). No extra port is opened otherwise, which also
keeps the e2e/upgrade tests quiet and free of port clashes.

## 6. `deploy/Caddyfile`

New site block, TLS by Caddy as for the other names:

```
api.zikriyondb.zeaipc.in {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8081
}
```

## 7. `deploy/zikriyon-relay.service`

`Environment="ZIKRIYON_MASTER_KEY=change_me_in_production"` in `[Service]`.

**Replace it before you start the service:**

```sh
openssl rand -hex 32
```

An empty value keeps the API disabled, which is the safe default.

## 8. Fresh init (`crates/zdb-relay/src/cli.rs`)

`zikriyon-relay init` now recovers cleanly when `relay.json` was deleted:

* it still refuses to overwrite an existing `relay.json` (the old test for that
  still passes);
* it validates `tunnels.json` **before** writing anything, so a corrupt tunnel
  file stops the command with the file left untouched;
* it creates an empty `tunnels.json` when missing, so `serve` has something to
  read;
* it keeps existing tunnels and says how many it kept, instead of silently
  starting from zero.

Tests added: `init_works_again_after_the_config_is_deleted`,
`init_refuses_a_corrupt_tunnel_directory`.

## Build and test

```sh
cargo check --workspace
cargo test --workspace
cargo build --release --workspace
```

No dependency was added or removed, so `Cargo.toml` and `Cargo.lock` are
unchanged. The workspace already declares `rust-version = "1.89"` (the brief
said 1.75; the tree needs 1.89, so the manifest value was left alone).

## Deploying the update

```sh
systemctl stop zikriyon-relay
# back up /var/lib/zikriyon-relay first
install -m 755 target/release/zikriyon-relay /usr/local/bin/zikriyon-relay
# copy deploy/Caddyfile and deploy/zikriyon-relay.service into place,
# set a real ZIKRIYON_MASTER_KEY, then:
systemctl daemon-reload
systemctl start zikriyon-relay
curl -sS http://127.0.0.1:8081/health -H "Authorization: Bearer $ZIKRIYON_MASTER_KEY"
```

## Notes

* Tokens are never stored: only their SHA-256 hash lands in `tunnels.json`, and
  the plain token is returned exactly once by the create call.
* The control plane binds loopback only. Caddy terminates TLS; do not publish
  port 8081.
* `add_tunnel_auto` reuses the existing validation, hashing, file writing and
  link formatting, so the CLI and the API cannot drift apart.
