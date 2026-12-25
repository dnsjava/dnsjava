// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;
import java.net.InetAddress;

/**
 * Automatic Multicast Tunneling relay record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8777">RFC 8777</a>
 * @since 3.7.2
 */
public class AMTRELAYRecord extends Record {
  /** No relay is specified. */
  public static final int NO_RELAY = 0;

  /** The relay is an IPv4 address. */
  public static final int IPV4 = 1;

  /** The relay is an IPv6 address. */
  public static final int IPV6 = 2;

  /** The relay is a domain name. */
  public static final int DOMAIN_NAME = 3;

  private int precedence;
  private boolean discoveryOptional;
  private int relayType;
  private InetAddress relayAddress;
  private Name relayName;

  AMTRELAYRecord() {}

  /**
   * Creates an AMTRELAY record without a relay.
   *
   * @param precedence the relay precedence.
   * @param discoveryOptional whether relay discovery is optional.
   */
  public AMTRELAYRecord(
      Name name, int dclass, long ttl, int precedence, boolean discoveryOptional) {
    super(name, Type.AMTRELAY, dclass, ttl);
    this.precedence = checkU8("precedence", precedence);
    this.discoveryOptional = discoveryOptional;
    relayType = NO_RELAY;
  }

  /**
   * Creates an AMTRELAY record with an IP relay address.
   *
   * @param precedence the relay precedence.
   * @param discoveryOptional whether relay discovery is optional.
   * @param relayAddress the IPv4 or IPv6 relay address.
   */
  public AMTRELAYRecord(
      Name name,
      int dclass,
      long ttl,
      int precedence,
      boolean discoveryOptional,
      InetAddress relayAddress) {
    super(name, Type.AMTRELAY, dclass, ttl);
    this.precedence = checkU8("precedence", precedence);
    this.discoveryOptional = discoveryOptional;
    if (relayAddress == null) {
      throw new IllegalArgumentException("relay address must not be null");
    }

    relayType = Address.familyOf(relayAddress) == Address.IPv4 ? IPV4 : IPV6;
    this.relayAddress = relayAddress;
  }

  /**
   * Creates an AMTRELAY record with a domain-name relay.
   *
   * @param precedence the relay precedence.
   * @param discoveryOptional whether relay discovery is optional.
   * @param relayName the relay domain name.
   */
  public AMTRELAYRecord(
      Name name, int dclass, long ttl, int precedence, boolean discoveryOptional, Name relayName) {
    super(name, Type.AMTRELAY, dclass, ttl);
    this.precedence = checkU8("precedence", precedence);
    this.discoveryOptional = discoveryOptional;
    this.relayType = DOMAIN_NAME;
    this.relayName = checkName("relayName", relayName);
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    precedence = in.readU8();
    int control = in.readU8();
    discoveryOptional = (control & 0x80) != 0;
    relayType = control & 0x7F;
    switch (relayType) {
      case NO_RELAY:
        if (in.remaining() != 0) {
          throw new WireParseException("AMTRELAY with no relay has data");
        }

        break;
      case IPV4:
        relayAddress = InetAddress.getByAddress(in.readByteArray(4));
        break;
      case IPV6:
        relayAddress = InetAddress.getByAddress(in.readByteArray(16));
        break;
      case DOMAIN_NAME:
        relayName = new Name(in);
        break;
      default:
        throw new WireParseException("unknown AMTRELAY relay type");
    }
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    precedence = st.getUInt8();
    int discovery = st.getUInt8();
    if (discovery > 1) {
      throw st.exception("invalid AMTRELAY discovery flag");
    }

    discoveryOptional = discovery == 1;
    relayType = st.getUInt8();
    switch (relayType) {
      case NO_RELAY:
        if (!".".equals(st.getString())) {
          throw st.exception("AMTRELAY with no relay must use '.'");
        }

        break;
      case IPV4:
        relayAddress = InetAddress.getByAddress(st.getAddressBytes(Address.IPv4));
        break;
      case IPV6:
        relayAddress = InetAddress.getByAddress(st.getAddressBytes(Address.IPv6));
        break;
      case DOMAIN_NAME:
        relayName = st.getName(origin);
        break;
      default:
        throw st.exception("unknown AMTRELAY relay type");
    }
  }

  @Override
  protected String rrToString() {
    String relay;
    switch (relayType) {
      case NO_RELAY:
        relay = ".";
        break;
      case IPV4:
      case IPV6:
        relay = relayAddress.getHostAddress();
        break;
      case DOMAIN_NAME:
        relay = relayName.toString();
        break;
      default:
        throw new IllegalStateException("invalid AMTRELAY relay type");
    }
    return precedence + " " + (discoveryOptional ? 1 : 0) + " " + relayType + " " + relay;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU8(precedence);
    out.writeU8((discoveryOptional ? 0x80 : 0) | relayType);
    switch (relayType) {
      case NO_RELAY:
        break;
      case IPV4:
      case IPV6:
        out.writeByteArray(relayAddress.getAddress());
        break;
      case DOMAIN_NAME:
        relayName.toWire(out, null, canonical);
        break;
      default:
        throw new IllegalStateException("invalid AMTRELAY relay type");
    }
  }

  /** Returns the relay precedence. */
  public int getPrecedence() {
    return precedence;
  }

  /** Returns whether relay discovery is optional. */
  public boolean isDiscoveryOptional() {
    return discoveryOptional;
  }

  /** Returns the relay type. */
  public int getRelayType() {
    return relayType;
  }

  /** Returns the IP relay address, or {@code null} for other relay types. */
  public InetAddress getRelayAddress() {
    return relayAddress;
  }

  /** Returns the relay name, or {@code null} for other relay types. */
  public Name getRelayName() {
    return relayName;
  }
}
