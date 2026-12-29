//
//  cyanide_ttl.m
//
//  Writes net.inet.ip.ttl and net.inet6.ip6.hlim by calling sysctlbyname
//  from inside a root process we attach to via Terminus RemoteCall.
//
//  Shape follows Cyanide/tweaks/powercuff.m (thermalmonitord one-shot).
//  The dlsym pattern (malloc/free in remote process + remote_write for
//  scratch) is lifted from Cyanide/tweaks/statbar.m line ~109.
//
//  Theory of operation, carrier-side:
//    - iOS origination TTL is set by net.inet.ip.ttl (default 64).
//    - A tethered client's IP packet is forwarded with its own TTL,
//      decremented by the iPhone on egress. AT&T's hotspot detector
//      flags "<64 = tethered" (historically; threshold model-dependent).
//    - Setting the iPhone's TTL to 65 makes the iPhone's own packets
//      egress at 65 and tethered packets egress at 64 (after decrement) —
//      i.e. both look "native" to the carrier instead of "<64 = tethered".
//    - Not verified against current AT&T firmware. Measure before trusting.
//

#import "cyanide_ttl.h"
#import "remote_objc.h"
#import "../TaskRop/RemoteCall.h"
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <errno.h>
#import <Foundation/Foundation.h>

// Target daemon. Must be root-owned so sysctl writes succeed, and Terminus
// RemoteCall must be able to attach. thermalmonitord is the known-working
// non-SpringBoard target (Powercuff uses it on the same 2-arm config).
static const char *kTTLTargetDaemon = "thermalmonitord";

// sysctl names. ip.ttl covers IPv4 origination TTL; ip6.hlim covers IPv6
// hop limit. Both need bumping or IPv6 traffic leaks the game to carriers
// that look at either stack.
static const char *kSysctlIPv4TTL  = "net.inet.ip.ttl";
static const char *kSysctlIPv6HLim = "net.inet6.ip6.hlim";

// --- internals --------------------------------------------------------------

// sysctlbyname(name, oldp, oldlenp, newp, newlen) executed inside the current
// RemoteCall target. Returns the sysctl return value (0 on success, -1 on
// failure) via rv_out. Returns false on round-trip failure (nothing applied).
static bool remote_sysctl_set_int(const char *name, int value, int *rv_out) {
    uint64_t r_name = r_alloc_str(name);
    if (!r_name) {
        printf("[TTL] r_alloc_str(%s) failed\n", name);
        return false;
    }

    // Allocate 4 bytes of scratch in the remote process, write our int there,
    // and pass its address as newp. malloc() is dlsym-callable from inside
    // any libc-linked process; statbar.m does the same for CFNumberGetValue.
    uint64_t r_newp = r_dlsym_call(R_TIMEOUT, "malloc",
                                   (uint64_t)sizeof(int), 0, 0, 0, 0, 0, 0, 0);
    if (!r_newp) {
        printf("[TTL] remote malloc(4) failed\n");
        r_free(r_name);
        return false;
    }

    if (!remote_write(r_newp, &value, sizeof(value))) {
        printf("[TTL] remote_write of value=%d failed\n", value);
        r_dlsym_call(R_TIMEOUT, "free", r_newp, 0, 0, 0, 0, 0, 0, 0);
        r_free(r_name);
        return false;
    }

    uint64_t rv = r_dlsym_call(R_TIMEOUT, "sysctlbyname",
                               r_name,              // const char *name
                               0,                   // void *oldp (unused)
                               0,                   // size_t *oldlenp (unused)
                               r_newp,              // const void *newp
                               (uint64_t)sizeof(int), // size_t newlen
                               0, 0, 0);
    bool ok = r_last_call_ok();

    r_dlsym_call(R_TIMEOUT, "free", r_newp, 0, 0, 0, 0, 0, 0, 0);
    r_free(r_name);

    if (!ok) {
        printf("[TTL] sysctlbyname(%s) round-trip failed\n", name);
        return false;
    }
    if (rv_out) *rv_out = (int)(int32_t)rv;
    return true;
}

static bool remote_sysctl_get_int(const char *name, int *out) {
    uint64_t r_name = r_alloc_str(name);
    if (!r_name) return false;

    uint64_t r_oldp = r_dlsym_call(R_TIMEOUT, "malloc",
                                   (uint64_t)sizeof(int), 0, 0, 0, 0, 0, 0, 0);
    uint64_t r_oldlenp = r_dlsym_call(R_TIMEOUT, "malloc",
                                      (uint64_t)sizeof(size_t), 0, 0, 0, 0, 0, 0, 0);
    if (!r_oldp || !r_oldlenp) {
        if (r_oldp)    r_dlsym_call(R_TIMEOUT, "free", r_oldp, 0, 0, 0, 0, 0, 0, 0);
        if (r_oldlenp) r_dlsym_call(R_TIMEOUT, "free", r_oldlenp, 0, 0, 0, 0, 0, 0, 0);
        r_free(r_name);
        return false;
    }

    size_t initial_len = sizeof(int);
    (void)remote_write(r_oldlenp, &initial_len, sizeof(initial_len));

    uint64_t rv = r_dlsym_call(R_TIMEOUT, "sysctlbyname",
                               r_name, r_oldp, r_oldlenp, 0, 0, 0, 0, 0);
    bool ok = r_last_call_ok() && ((int32_t)rv == 0);

    if (ok) {
        int val = 0;
        if (remote_read(r_oldp, &val, sizeof(val))) {
            if (out) *out = val;
        } else {
            ok = false;
        }
    }

    r_dlsym_call(R_TIMEOUT, "free", r_oldp,    0, 0, 0, 0, 0, 0, 0);
    r_dlsym_call(R_TIMEOUT, "free", r_oldlenp, 0, 0, 0, 0, 0, 0, 0);
    r_free(r_name);
    return ok;
}

// --- public -----------------------------------------------------------------

bool cyanide_ttl_apply(int value) {
    if (value < 1 || value > 255) {
        printf("[TTL] refusing TTL=%d (valid 1..255)\n", value);
        return false;
    }
    printf("[TTL] === entry === target=%d daemon=%s\n", value, kTTLTargetDaemon);

    remote_call_set_next_init_target_threads(kTTLTargetDaemon, 2);
    if (init_remote_call(kTTLTargetDaemon, false) != 0) {
        printf("[TTL] init_remote_call(%s) failed\n", kTTLTargetDaemon);
        return false;
    }

    // Log current values so Cody can confirm the write stuck.
    int before_v4 = -1, before_v6 = -1;
    (void)remote_sysctl_get_int(kSysctlIPv4TTL,  &before_v4);
    (void)remote_sysctl_get_int(kSysctlIPv6HLim, &before_v6);
    printf("[TTL] before: ip.ttl=%d ip6.hlim=%d\n", before_v4, before_v6);

    int rv_v4 = -1, rv_v6 = -1;
    bool ok_v4 = remote_sysctl_set_int(kSysctlIPv4TTL,  value, &rv_v4);
    bool ok_v6 = remote_sysctl_set_int(kSysctlIPv6HLim, value, &rv_v6);
    printf("[TTL] write: ipv4 ok=%d rv=%d | ipv6 ok=%d rv=%d\n",
           ok_v4, rv_v4, ok_v6, rv_v6);

    int after_v4 = -1, after_v6 = -1;
    (void)remote_sysctl_get_int(kSysctlIPv4TTL,  &after_v4);
    (void)remote_sysctl_get_int(kSysctlIPv6HLim, &after_v6);
    printf("[TTL] after:  ip.ttl=%d ip6.hlim=%d\n", after_v4, after_v6);

    destroy_remote_call();

    bool applied = ok_v4 && ok_v6 && rv_v4 == 0 && rv_v6 == 0 &&
                   after_v4 == value && after_v6 == value;
    printf("[TTL] === exit === applied=%d\n", applied);
    return applied;
}

bool cyanide_ttl_read(int *out_ipv4_ttl, int *out_ipv6_hlim) {
    remote_call_set_next_init_target_threads(kTTLTargetDaemon, 2);
    if (init_remote_call(kTTLTargetDaemon, false) != 0) {
        printf("[TTL] (read) init_remote_call(%s) failed\n", kTTLTargetDaemon);
        return false;
    }
    bool ok_v4 = remote_sysctl_get_int(kSysctlIPv4TTL,  out_ipv4_ttl);
    bool ok_v6 = remote_sysctl_get_int(kSysctlIPv6HLim, out_ipv6_hlim);
    destroy_remote_call();
    return ok_v4 && ok_v6;
}
