// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Beyhan Oğur
#![forbid(unsafe_code)]

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod access_list;
pub mod acme;
pub mod admin;
pub mod alerts;
pub mod bots;
pub mod cache;
pub mod certs;
pub mod challenges;
pub mod config;
pub mod crs;
pub mod feeds;
pub mod fingerprint;
pub mod geoip;
pub mod honeypot;
pub mod icap;
pub mod js_challenge;
pub mod logs;
pub mod metrics;
pub mod normalize;
pub mod proxy;
pub mod ratelimit;
pub mod response;
pub mod routes;
pub mod runtime;
pub mod state;
pub mod store;
pub mod syslog;
pub mod update;
pub mod waf;
pub mod web;
