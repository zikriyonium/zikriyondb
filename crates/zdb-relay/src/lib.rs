// SPDX-License-Identifier: BUSL-1.1
//! # zdb-relay
//!
//! Gives every Zikriyon server (a phone, a Raspberry Pi, a PC behind a
//! router) a unique public address such as `https://xyz.phone.zeaipc.in.net`.
//!
//! The device opens an outbound connection (the *tunnel*) to the relay and
//! authenticates with a secret token. Public HTTP requests for
//! `xyz.phone.zeaipc.in.net` are forwarded through that tunnel and the
//! device's answer is returned. No router configuration is needed.
//!
//! * [`config`]: relay settings and the tunnel directory (`tunnels.json`)
//! * [`sessions`]: live tunnel connections
//! * [`relay`]: the routing and handshake logic
//! * [`control_plane`]: the local HTTP API for creating and listing tunnels
//! * [`server`]: sockets and threads
//! * [`tlscfg`]: the `relay-tls.json` file (TLS for the tunnel port)
//! * [`tlsgen`]: certificate generation for the tunnel port
//! * [`cli`]: the `zikriyon-relay` commands
//!
//! TLS for the *public* HTTP side is done by Caddy or nginx in front of the
//! relay. The tunnel port itself speaks TLS 1.3 when `relay-tls.json` exists.

pub mod cli;
pub mod cloud;
pub mod config;
pub mod control_plane;
pub mod pages;
pub mod relay;
pub mod server;
pub mod sessions;
pub mod tls_cmds;
pub mod tlscfg;
pub mod tlsgen;
pub mod upgrade;
#[cfg(test)]
mod tls_e2e_tests;

#[cfg(test)]
mod upgrade_tests;
