//! Gateway engine - manages default routes and monitors upstream gateways.
//!
//! # Overview
//!
//! This module translates [`Gateway`] configuration into live kernel routing
//! state and provides health-check probing for each configured gateway.
//!
//! | Function                            | Purpose                                  |
//! |-------------------------------------|------------------------------------------|
//! | [`list_kernel_gateways_with_ipv6`]  | Read default routes from the kernel.     |
//! | [`apply_gateway_with_ipv6`]         | Write or remove a static default route.  |
//! | [`probe_gateway`]                   | Single ICMP ping health check for one IP.|
//! | [`probe_all_gateways`]              | Probe every configured gateway.          |
//!
//! DHCP and PPPoE gateways are **not** written by this module - their default
//! routes are managed by `dhclient` / `pppd` respectively.  This engine only
//! writes routes for gateways that have an explicit `gateway_ip`.

use std::{collections::HashSet, net::IpAddr};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{debug, info, warn};

use crate::config::models::{is_valid_interface_name, Gateway};

// ---------------------------------------------------------------------------
// Status type
// ---------------------------------------------------------------------------

/// Live health state of a gateway.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum GatewayState {
    /// Gateway responded to the most recent ICMP probe.
    Online,
    /// Gateway did not respond to the most recent ICMP probe.
    Offline,
    /// No probe has been attempted yet or probing is not configured.
    Unknown,
}

/// A default route entry as currently seen in the kernel routing table.
#[derive(Debug, Clone, Serialize)]
pub struct KernelGateway {
    /// Interface the default route is via.
    pub interface: String,
    /// Current gateway IP from the routing table (`None` for on-link routes).
    pub gateway_ip: Option<String>,
    /// Live health state (populated by [`probe_gateway`]).
    pub state: GatewayState,
}

// Raw shape of one entry in `ip -j route show default`.
#[derive(Debug, Deserialize)]
struct IpRouteEntry {
    #[serde(default)]
    gateway: Option<String>,
    dev: String,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Read live IPv4 default routes, plus IPv6 defaults when enabled.
///
/// Runs `ip -j route show default` (and the `-6` variant when `ipv6_enabled`)
/// and returns one [`KernelGateway`] per default route entry.  Returns an empty
/// list on any error.
pub async fn list_kernel_gateways_with_ipv6(ipv6_enabled: bool) -> Vec<KernelGateway> {
    let mut gateways = list_kernel_gateways_for_family(&["-j", "route", "show", "default"]).await;
    if ipv6_enabled {
        gateways.extend(
            list_kernel_gateways_for_family(&["-j", "-6", "route", "show", "default"]).await,
        );
    }
    gateways
}

async fn list_kernel_gateways_for_family(args: &[&str]) -> Vec<KernelGateway> {
    let out = Command::new("ip").args(args).output().await;

    let out = match out {
        Ok(o) => o,
        Err(e) => {
            warn!(error = %e, args = ?args, "gateway: failed to run ip route");
            return vec![];
        }
    };

    if !out.status.success() {
        warn!(
            stderr = %String::from_utf8_lossy(&out.stderr),
            args = ?args,
            "gateway: ip route show default failed"
        );
        return vec![];
    }

    let entries: Vec<IpRouteEntry> = serde_json::from_slice(&out.stdout).unwrap_or_default();

    dedupe_kernel_gateways(
        entries
            .into_iter()
            .map(|e| KernelGateway {
                interface: e.dev,
                gateway_ip: e.gateway,
                state: GatewayState::Unknown,
            })
            .collect(),
    )
}

fn dedupe_kernel_gateways(gateways: Vec<KernelGateway>) -> Vec<KernelGateway> {
    let mut seen = HashSet::new();

    gateways
        .into_iter()
        .filter(|gateway| seen.insert((gateway.interface.clone(), gateway.gateway_ip.clone())))
        .collect()
}

/// Apply a static gateway route to the kernel.
///
/// Runs `ip route replace default via <ip> dev <iface>` for gateways with a
/// configured `gateway_ip`.  If the gateway is disabled, the route is removed
/// instead.  Gateways without a `gateway_ip` (DHCP / PPPoE) are skipped.
/// IPv6 gateways are only applied when `ipv6_enabled` is set.
///
/// # Errors
///
/// Returns an error string if the gateway IP or interface name is invalid, or
/// if the `ip route` command cannot be spawned or exits with a non-zero status.
pub async fn apply_gateway_with_ipv6(gw: &Gateway, ipv6_enabled: bool) -> Result<(), String> {
    let ip = match &gw.gateway_ip {
        Some(ip) => ip
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid gateway IP {ip:?}"))?,
        None => {
            debug!(
                name = %gw.name,
                "gateway: skipping auto-discovered gateway (DHCP/PPPoE)"
            );
            return Ok(());
        }
    };
    if !is_valid_interface_name(&gw.interface) {
        return Err(format!("invalid gateway interface {:?}", gw.interface));
    }
    let is_ipv6 = ip.is_ipv6();
    let ip = ip.to_string();
    if is_ipv6 && !ipv6_enabled {
        return Err("IPv6 gateway requires system ipv6Enabled".to_string());
    }

    if !gw.enabled {
        info!(name = %gw.name, ip = %ip, "gateway: removing disabled gateway route");
        if is_ipv6 {
            let _ = Command::new("ip")
                .args([
                    "-6",
                    "route",
                    "del",
                    "default",
                    "via",
                    &ip,
                    "dev",
                    &gw.interface,
                ])
                .output()
                .await;
        } else {
            let _ = Command::new("ip")
                .args(["route", "del", "default", "via", &ip, "dev", &gw.interface])
                .output()
                .await;
        }
        return Ok(());
    }

    info!(
        name  = %gw.name,
        ip    = %ip,
        iface = %gw.interface,
        "gateway: applying default route"
    );

    let mut cmd = Command::new("ip");
    if is_ipv6 {
        cmd.args([
            "-6",
            "route",
            "replace",
            "default",
            "via",
            &ip,
            "dev",
            &gw.interface,
        ]);
    } else {
        cmd.args([
            "route",
            "replace",
            "default",
            "via",
            &ip,
            "dev",
            &gw.interface,
        ]);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| format!("failed to run ip route replace: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "ip route replace default via {ip} dev {} failed: {stderr}",
            gw.interface
        ));
    }

    Ok(())
}

/// Probe a single IP address with one ICMP ping (2-second timeout).
///
/// Returns [`GatewayState::Online`] if the ping succeeds,
/// [`GatewayState::Offline`] otherwise.  Returns [`GatewayState::Unknown`]
/// without probing if `ip` is not a valid IP address.
pub async fn probe_gateway(ip: &str) -> GatewayState {
    let Ok(ip) = ip.parse::<IpAddr>() else {
        warn!(ip = ?ip, "gateway: skipping probe of invalid IP address");
        return GatewayState::Unknown;
    };
    let program = if ip.is_ipv6() { "ping6" } else { "ping" };
    match Command::new(program)
        .args(["-c", "1", "-W", "2", &ip.to_string()])
        .output()
        .await
    {
        Ok(o) if o.status.success() => GatewayState::Online,
        _ => GatewayState::Offline,
    }
}

/// Probe every configured gateway and return `(gateway, state)` pairs.
///
/// The probe IP is chosen as:
/// 1. `gw.monitor_ip` if set.
/// 2. `gw.gateway_ip` if set.
/// 3. `GatewayState::Unknown` if neither is available (e.g. DHCP gateway with
///    no `monitor_ip` configured).
///
/// Disabled gateways are returned with `GatewayState::Unknown` without
/// probing.
pub async fn probe_all_gateways(gateways: &[Gateway]) -> Vec<(&Gateway, GatewayState)> {
    let mut results = Vec::with_capacity(gateways.len());

    for gw in gateways {
        if !gw.enabled {
            results.push((gw, GatewayState::Unknown));
            continue;
        }

        let probe_ip = gw.monitor_ip.as_deref().or(gw.gateway_ip.as_deref());

        let state = match probe_ip {
            Some(ip) => probe_gateway(ip).await,
            None => GatewayState::Unknown,
        };

        results.push((gw, state));
    }

    results
}

#[cfg(test)]
mod tests {
    use super::{
        apply_gateway_with_ipv6, dedupe_kernel_gateways, probe_gateway, Gateway, GatewayState,
        KernelGateway,
    };

    fn gateway(interface: &str, gateway_ip: &str) -> Gateway {
        Gateway {
            name: "WAN_GW".into(),
            description: None,
            interface: interface.into(),
            gateway_ip: Some(gateway_ip.into()),
            monitor_ip: None,
            weight: 1,
            enabled: true,
        }
    }

    #[tokio::test]
    async fn apply_gateway_rejects_values_that_are_not_an_ip_or_interface() {
        let err = apply_gateway_with_ipv6(&gateway("eth0", "-batch"), true)
            .await
            .unwrap_err();
        assert!(err.contains("invalid gateway IP"), "{err}");

        let err = apply_gateway_with_ipv6(&gateway("-batch", "192.0.2.1"), true)
            .await
            .unwrap_err();
        assert!(err.contains("invalid gateway interface"), "{err}");
    }

    #[tokio::test]
    async fn probe_gateway_does_not_probe_invalid_ip() {
        assert_eq!(probe_gateway("-f").await, GatewayState::Unknown);
    }

    fn kernel_gateway(interface: &str, gateway_ip: Option<&str>) -> KernelGateway {
        KernelGateway {
            interface: interface.to_string(),
            gateway_ip: gateway_ip.map(str::to_string),
            state: GatewayState::Unknown,
        }
    }

    #[test]
    fn dedupe_kernel_gateways_drops_exact_route_duplicates() {
        let gateways = dedupe_kernel_gateways(vec![
            kernel_gateway("ens18", Some("192.168.20.1")),
            kernel_gateway("ens18", Some("192.168.20.1")),
            kernel_gateway("ens19", Some("192.168.30.1")),
            kernel_gateway("ens18", Some("192.168.20.254")),
        ]);

        assert_eq!(gateways.len(), 3);
        assert_eq!(gateways[0].interface, "ens18");
        assert_eq!(gateways[0].gateway_ip.as_deref(), Some("192.168.20.1"));
        assert_eq!(gateways[1].interface, "ens19");
        assert_eq!(gateways[1].gateway_ip.as_deref(), Some("192.168.30.1"));
        assert_eq!(gateways[2].interface, "ens18");
        assert_eq!(gateways[2].gateway_ip.as_deref(), Some("192.168.20.254"));
    }
}
