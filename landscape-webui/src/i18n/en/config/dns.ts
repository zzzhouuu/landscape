export default {
  dns_title: "DNS Cache",
  dns_transports: "DNS listens on both UDP/53 and TCP/53.",
  save_cache: "Save Cache Settings",
  cache_capacity: "Cache Capacity",
  cache_capacity_desc: "Maximum records allowed in DNS cache",
  cache_ttl: "Cache TTL (s)",
  cache_ttl_desc: "Maximum retention time for DNS cache records",
  cache_negative_ttl: "Negative Cache TTL (s)",
  cache_negative_ttl_desc:
    "Retention time for negative (NXDOMAIN/NODATA) DNS records",
  cache_optimistic: "Optimistic Cache",
  cache_optimistic_desc:
    "Answer from expired records while refreshing them in the background",
  cache_max_stale: "Max Stale Age (s)",
  cache_max_stale_desc: "How long past expiry a record can still be served",
  cache_stale_ttl: "Stale TTL (s)",
  cache_stale_ttl_desc:
    "TTL sent to clients with expired records, capped at the record's original TTL",
  cache_persist: "Persist Cache",
  cache_persist_desc:
    "Save the cache on a clean stop or restart and restore it on start. Not saved on power loss",

  dns_guard_title: "DNS Bypass Protection",
  save_guard: "Save Bypass Protection",
  guard_redirect_plain: "Take Over Port 53",
  guard_redirect_plain_desc:
    "Answer queries that LAN devices send to public DNS servers",
  guard_block_encrypted: "Block Encrypted DNS",
  guard_block_encrypted_desc:
    "Block common DoH services, DoT/DoQ (port 853) and iCloud Private Relay. Allow rules in DNS redirects override the hostname blocking",
  guard_exempt_devices: "Exempt Devices",
  guard_exempt_devices_placeholder: "Select a device or enter a MAC address",
  guard_exempt_devices_desc:
    "Add DNS servers you host on the LAN. Otherwise their upstream queries are taken over or blocked",

  doh_title: "DNS over HTTPS (DoH)",
  save_doh: "Save DoH Settings",
  doh_listen_port: "DoH Listen Port",
  doh_port_reserved: "Port 53 is reserved for DNS and cannot be used for DoH",
  doh_port_desc: "Leave empty for port 6053. Port 53 is reserved.",
  doh_http_endpoint: "DoH Request Path",
  doh_dhcp_renewal:
    "After an endpoint change, existing DHCPv4 clients may use the previous endpoint until they renew their lease.",
};
