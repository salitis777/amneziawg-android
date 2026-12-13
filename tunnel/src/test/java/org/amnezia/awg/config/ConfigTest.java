/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.amnezia.awg.config;

import org.junit.Test;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.Objects;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ConfigTest {

    @Test(expected = BadConfigException.class)
    public void invalid_config_throws() throws IOException, BadConfigException {
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("broken.conf")) {
            Config.parse(is);
        }
    }

    @Test
    public void valid_config_parses_correctly() throws IOException, ParseException {
        Config config = null;
        final Collection<InetNetwork> expectedAllowedIps = new HashSet<>(Arrays.asList(InetNetwork.parse("0.0.0.0/0"), InetNetwork.parse("::0/0")));
        try (final InputStream is = Objects.requireNonNull(getClass().getClassLoader()).getResourceAsStream("working.conf")) {
            config = Config.parse(is);
        } catch (final BadConfigException e) {
            fail("'working.conf' should never fail to parse");
        }
        assertNotNull("config cannot be null after parsing", config);
        assertTrue(
                "No applications should be excluded by default",
                config.getInterface().getExcludedApplications().isEmpty()
        );
        assertEquals("Test config has exactly one peer", 1, config.getPeers().size());
        assertEquals("Test config's allowed IPs are 0.0.0.0/0 and ::0/0", config.getPeers().get(0).getAllowedIps(), expectedAllowedIps);
        assertEquals("Test config has one DNS server", 1, config.getInterface().getDnsServers().size());
    }
    @Test
    public void explicitNetworkMasksAreRangeCheckedAndHostRoutesDefaultToFullWidth()
            throws ParseException {
        assertEquals(32, InetNetwork.parse("192.0.2.1").getMask());
        assertEquals(128, InetNetwork.parse("2001:db8::1").getMask());
        assertEquals(0, InetNetwork.parse("0.0.0.0/0").getMask());
        assertEquals(0, InetNetwork.parse("::/0").getMask());
        assertInvalidNetwork("192.0.2.1/-1");
        assertInvalidNetwork("192.0.2.1/33");
        assertInvalidNetwork("2001:db8::1/-1");
        assertInvalidNetwork("2001:db8::1/129");
    }

    @Test
    public void persistentKeepaliveAcceptsWireGuardValuesAndRejectsOutOfRange()
            throws IOException, BadConfigException {
        assertEquals("25", parsePeerKeepalive("25"));
        assertEquals("0", parsePeerKeepalive("0"));
        assertEquals("65535", parsePeerKeepalive("65535"));
        assertEquals("22-30", parsePeerKeepalive("22-30"));
        assertTrue(parsePeerKeepalive("off") == null);
        assertInvalidKeepalive("-1");
        assertInvalidKeepalive("65536");
        assertInvalidKeepalive("30-22");
        assertInvalidKeepalive("1-65536");
        assertInvalidKeepalive("25seconds");
    }

    @Test
    public void dnsSearchDomainsSurviveSerializationWithoutDnsIpAddresses()
            throws IOException, BadConfigException {
        final String configText =
                "[Interface]\\n" +
                "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=\\n" +
                "DNS = example.com, corp.example\\n" +
                "[Peer]\\n" +
                "PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\\n" +
                "Endpoint = 192.0.2.1:51820\\n";
        final Config original = Config.parse(new java.io.ByteArrayInputStream(
                configText.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        final Config reparsed = Config.parse(new java.io.ByteArrayInputStream(
                original.toAwgQuickString().getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertTrue(original.getInterface().getDnsServers().isEmpty());
        assertEquals(original.getInterface().getDnsSearchDomains(),
                reparsed.getInterface().getDnsSearchDomains());
    }

    private static void assertInvalidNetwork(final String value) {
        try {
            InetNetwork.parse(value);
            fail("Expected invalid network mask: " + value);
        } catch (final ParseException expected) {
            // Expected.
        }
    }

    private static String parsePeerKeepalive(final String value)
            throws IOException, BadConfigException {
        final String configText =
                "[Interface]\\n" +
                "PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=\\n" +
                "[Peer]\\n" +
                "PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=\\n" +
                "PersistentKeepalive = " + value + "\\n";
        final Config config = Config.parse(new java.io.ByteArrayInputStream(
                configText.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return config.getPeers().get(0).getPersistentKeepalive().orElse(null);
    }

    private static void assertInvalidKeepalive(final String value) throws IOException {
        try {
            parsePeerKeepalive(value);
            fail("Expected invalid PersistentKeepalive: " + value);
        } catch (final BadConfigException expected) {
            assertEquals(BadConfigException.Location.PERSISTENT_KEEPALIVE,
                    expected.getLocation());
        }
    }

}
