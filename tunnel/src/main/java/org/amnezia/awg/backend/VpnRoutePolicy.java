package org.amnezia.awg.backend;

import org.amnezia.awg.config.InetNetwork;

import java.net.Inet4Address;
import java.util.Collection;

/**
 * Computes Android VPN routes needed to preserve single-peer full-tunnel kill-switch behavior.
 */
final class VpnRoutePolicy {
    private VpnRoutePolicy() {
        throw new AssertionError("No instances");
    }

    static boolean shouldAddIpv4KillSwitchDropRoute(
            int peerCount, Collection<InetNetwork> allowedIps) {
        return shouldAddKillSwitchDropRoute(peerCount, allowedIps, true);
    }

    static boolean shouldAddIpv6KillSwitchDropRoute(
            int peerCount, Collection<InetNetwork> allowedIps) {
        return shouldAddKillSwitchDropRoute(peerCount, allowedIps, false);
    }

    private static boolean shouldAddKillSwitchDropRoute(
            int peerCount, Collection<InetNetwork> allowedIps, boolean ipv4) {
        if (peerCount != 1)
            return false;

        boolean hasAnyDefaultRoute = false;
        boolean hasFamilyDefaultRoute = false;
        for (final InetNetwork allowedIp : allowedIps) {
            if (allowedIp.getMask() != 0)
                continue;
            hasAnyDefaultRoute = true;
            final boolean allowedIpIsIpv4 = allowedIp.getAddress() instanceof Inet4Address;
            if (allowedIpIsIpv4 == ipv4)
                hasFamilyDefaultRoute = true;
        }
        return hasAnyDefaultRoute && !hasFamilyDefaultRoute;
    }
}
