package org.amnezia.awg.backend;

import org.amnezia.awg.config.InetNetwork;
import org.amnezia.awg.config.ParseException;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class VpnRoutePolicyTest {

    @Test
    public void ipv4FullTunnelBlocksIpv6EvenWhenInterfaceHasIpv6AddressOrDns()
            throws ParseException {
        assertFalse(VpnRoutePolicy.shouldAddIpv4KillSwitchDropRoute(
                1, Collections.singleton(InetNetwork.parse("0.0.0.0/0"))));
        assertTrue(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(
                1, Collections.singleton(InetNetwork.parse("0.0.0.0/0"))));
    }

    @Test
    public void ipv6FullTunnelBlocksIpv4EvenWhenInterfaceHasIpv4AddressOrDns()
            throws ParseException {
        assertTrue(VpnRoutePolicy.shouldAddIpv4KillSwitchDropRoute(
                1, Collections.singleton(InetNetwork.parse("::/0"))));
        assertFalse(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(
                1, Collections.singleton(InetNetwork.parse("::/0"))));
    }

    @Test
    public void dualStackFullTunnelDoesNotAddDropRoutes() throws ParseException {
        final java.util.Set<InetNetwork> allowedIps = new java.util.LinkedHashSet<>(Arrays.asList(
                InetNetwork.parse("0.0.0.0/0"),
                InetNetwork.parse("::/0")
        ));
        assertFalse(VpnRoutePolicy.shouldAddIpv4KillSwitchDropRoute(1, allowedIps));
        assertFalse(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(1, allowedIps));
    }

    @Test
    public void singlePeerFullTunnelBlocksUncoveredFamilyDespiteSpecificRoutes()
            throws ParseException {
        final java.util.Set<InetNetwork> allowedIps = new java.util.LinkedHashSet<>(Arrays.asList(
                InetNetwork.parse("0.0.0.0/0"),
                InetNetwork.parse("2001:db8::/32")
        ));
        assertTrue(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(1, allowedIps));
    }

    @Test
    public void splitTunnelAndMultiplePeersKeepExistingFamilyBehavior()
            throws ParseException {
        final java.util.Set<InetNetwork> splitRoutes = Collections.singleton(
                InetNetwork.parse("192.0.2.0/24"));
        assertFalse(VpnRoutePolicy.shouldAddIpv4KillSwitchDropRoute(1, splitRoutes));
        assertFalse(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(1, splitRoutes));

        final java.util.Set<InetNetwork> fullRoute = Collections.singleton(
                InetNetwork.parse("0.0.0.0/0"));
        assertFalse(VpnRoutePolicy.shouldAddIpv4KillSwitchDropRoute(2, fullRoute));
        assertFalse(VpnRoutePolicy.shouldAddIpv6KillSwitchDropRoute(2, fullRoute));
    }
}
