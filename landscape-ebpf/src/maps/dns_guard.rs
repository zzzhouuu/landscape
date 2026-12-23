//! Settings of the LAN DNS guard (`dns_guard_map`, `dns_guard_exempt_map`).

use landscape_common::system::config::DnsGuardRuntimeConfig;
use libbpf_rs::{MapCore, MapFlags, MapHandle, MapType};

use crate::LandscapeMapPath;
use crate::bpf_error::LdEbpfResult;
use crate::maps::{
    MapCreateSpec, apply_raw_map_diff, diff_raw_map, recreate_pinned_map, snapshot_raw_map,
};

/// Pin 文件名 = C map 符号名（见 `lan/dns_guard.h`）。
pub(crate) const DNS_GUARD_MAP_PIN: &str = "dns_guard_map";
pub(crate) const DNS_GUARD_EXEMPT_MAP_PIN: &str = "dns_guard_exempt_map";

const REDIRECT_PLAIN: u32 = 1;
const BLOCK_ENCRYPTED: u32 = 2;

pub(crate) const DNS_GUARD_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Array,
    name: DNS_GUARD_MAP_PIN,
    key_size: 4,
    value_size: 4,
    max_entries: 1,
    map_flags: 0,
    inner: None,
};

pub(crate) const DNS_GUARD_EXEMPT_MAP_SPEC: MapCreateSpec = MapCreateSpec {
    map_type: MapType::Hash,
    name: DNS_GUARD_EXEMPT_MAP_PIN,
    key_size: 6,
    value_size: 1,
    max_entries: 1024,
    map_flags: 0,
    inner: None,
};

pub fn init_dns_guard_maps(paths: &LandscapeMapPath) -> LdEbpfResult<()> {
    recreate_pinned_map(&DNS_GUARD_MAP_SPEC, &paths.dns_guard_map)?;
    recreate_pinned_map(&DNS_GUARD_EXEMPT_MAP_SPEC, &paths.dns_guard_exempt_map)?;
    Ok(())
}

pub(crate) fn set_dns_guard(
    paths: &LandscapeMapPath,
    config: &DnsGuardRuntimeConfig,
) -> LdEbpfResult<()> {
    let map = MapHandle::from_pinned_path(&paths.dns_guard_map)?;
    let exempt_map = MapHandle::from_pinned_path(&paths.dns_guard_exempt_map)?;
    set_dns_guard_with_maps(&map, &exempt_map, config)
}

pub(crate) fn set_dns_guard_with_maps<M: MapCore>(
    map: &M,
    exempt_map: &M,
    config: &DnsGuardRuntimeConfig,
) -> LdEbpfResult<()> {
    let mut flags = 0;
    if config.redirect_plain {
        flags |= REDIRECT_PLAIN;
    }
    if config.block_encrypted {
        flags |= BLOCK_ENCRYPTED;
    }
    // The list only matters while a flag is set. Fill it before the guard starts.
    if flags != 0 {
        let exempt = config
            .exempt_devices
            .iter()
            .map(|mac| (vec![mac.0, mac.1, mac.2, mac.3, mac.4, mac.5], vec![1]))
            .collect();
        apply_raw_map_diff(exempt_map, diff_raw_map(&snapshot_raw_map(exempt_map)?, &exempt))?;
    }
    map.update(&0u32.to_ne_bytes(), &flags.to_ne_bytes(), MapFlags::ANY)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::tc_lan_route::TcLanRouteSkelBuilder;
    use libbpf_rs::skel::SkelBuilder as _;

    #[test]
    fn dns_guard_map_params_match_skel() {
        let mut obj = std::mem::MaybeUninit::uninit();
        let open = TcLanRouteSkelBuilder::default().open(&mut obj).expect("open anchor skel");
        crate::maps::assert_skel_map_matches(&open.maps.dns_guard_map, &DNS_GUARD_MAP_SPEC);
        crate::maps::assert_skel_map_matches(
            &open.maps.dns_guard_exempt_map,
            &DNS_GUARD_EXEMPT_MAP_SPEC,
        );
    }
}
