//
//  cyanide_ttl.h
//
//  One-shot hotspot-TTL override. Opens a RemoteCall session into a root
//  daemon and writes net.inet.ip.ttl + net.inet6.ip6.hlim via sysctlbyname.
//
//  Intent: make tethered-client traffic egress at TTL=64 (= looks native to
//  carrier) by setting the iPhone's origination TTL to 65, so the one-hop
//  decrement on the forwarded packet lands on 64. See tweet/thread this was
//  modeled after: gheeunit's Dec 2026 Terminus+Cyanide TTL run.
//
//  Non-persistent: resets at reboot. Re-run after every boot.
//

#ifndef cyanide_ttl_h
#define cyanide_ttl_h

#include <stdbool.h>
#include <stdint.h>

// Apply TTL=`value` and hop-limit=`value` across all new outbound sockets
// system-wide via a one-shot RemoteCall into thermalmonitord (root).
//
// Returns true only if both sysctlbyname calls verifiably completed.
// On false, nothing may have been applied; safe to retry.
bool cyanide_ttl_apply(int value);

// Read the current kernel values back the same way (for before/after logging).
// Writes to the out params only when the call succeeds.
bool cyanide_ttl_read(int *out_ipv4_ttl, int *out_ipv6_hlim);

#endif
