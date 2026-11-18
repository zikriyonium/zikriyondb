// SPDX-License-Identifier: BUSL-1.1
//! # zdb-server
//!
//! The ZikriyonDB HTTP server.
//!
//! * [`config`]: the `zikriyon.json` configuration file
//! * [`auth`]: API key generation, hashing and checking
//! * [`authz`]: which tables a statement touches, and what a key may do
//! * [`accounts`], [`password`], [`rls`]: end-user accounts, password
//!   hashing and row-level security policies
//! * [`json`]: JSON to/from database values
//! * [`ratelimit`]: per-key token buckets
//! * [`routes`]: the request router (pure: no sockets, easy to test)
//! * [`server`]: the threaded HTTP listener
//! * [`tunnel_proto`], [`tunnel_client`], [`pairing`]: reaching this server
//!   through a relay (`xyz.phone.zeaipc.in.net`) when it is behind a NAT
//! * [`tls`], [`tls_bridge`]: TLS for the tunnel
//! * [`util`]: small helpers
//! * [`cli`]: the `zikriyon` commands

pub mod accounts;
pub mod auth;
pub mod authz;
pub mod cli;
pub mod config;
pub mod json;
pub mod https_front;
pub mod pairing;
pub mod password;
pub mod ratelimit;
pub mod rls;
pub mod routes;
pub mod server;
pub mod site;
pub mod site_cmds;
pub mod studio;
pub mod tls;
pub mod tls_bridge;
pub mod tls_reload;
pub mod tunnel_client;
pub mod tunnel_cmds;
pub mod tunnel_http;
pub mod tunnel_proto;
pub mod tunnel_tls;
pub mod util;
