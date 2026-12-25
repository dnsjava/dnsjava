// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * ISDN - identifies the ISDN number and subaddress associated with a name.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc1183">RFC 1183: New DNS RR Definitions</a>
 * @since 1.6.0
 */
public class ISDNRecord extends Record {
  private byte[] address;
  private byte[] subAddress;

  ISDNRecord() {}

  /**
   * Creates an ISDN Record from the given data.
   *
   * @param address The ISDN number associated with the domain.
   * @param subAddress The subaddress, if any.
   * @throws IllegalArgumentException One of the strings is invalid.
   */
  public ISDNRecord(Name name, int dclass, long ttl, String address, String subAddress) {
    super(name, Type.ISDN, dclass, ttl);
    try {
      this.address = byteArrayFromString(address);
      if (subAddress != null) {
        this.subAddress = byteArrayFromString(subAddress);
      }
    } catch (TextParseException e) {
      throw new IllegalArgumentException(e.getMessage());
    }
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    address = in.readCountedString();
    if (in.remaining() > 0) {
      subAddress = in.readCountedString();
    }
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    try {
      address = byteArrayFromString(st.getString());
      Tokenizer.Token t = st.get();
      if (t.isString()) {
        subAddress = byteArrayFromString(t.value());
      } else {
        st.unget();
      }
    } catch (TextParseException e) {
      throw st.exception(e.getMessage());
    }
  }

  /**
   * Returns the ISDN number associated with the domain as a string.
   *
   * @param escape if {@code true}, returns the RR textual representation of the underlying bytes.
   *     If {@code false}, returns just the simple string using the UTF-8 charset with no additional
   *     escaping.
   * @since 3.6.5
   */
  public String getAddress(boolean escape) {
    return escape ? byteArrayToString(address, false) : new String(address, StandardCharsets.UTF_8);
  }

  /**
   * Returns the ISDN number associated with the domain as a string, escaped for RR textual
   * representation.
   */
  public String getAddress() {
    return getAddress(true);
  }

  /**
   * Returns the ISDN number associated with the domain as a raw byte-array.
   *
   * @since 3.6.5
   */
  public byte[] getAddressAsByteArray() {
    return address;
  }

  /**
   * Returns the ISDN subaddress as a string, or {@code null} if there is none.
   *
   * @param escape if {@code true}, returns the RR textual representation of the underlying bytes.
   *     If {@code false}, returns just the simple string using the UTF-8 charset with no additional
   *     escaping.
   * @since 3.6.5
   */
  public String getSubAddress(boolean escape) {
    if (subAddress == null) {
      return null;
    }
    return escape
        ? byteArrayToString(subAddress, false)
        : new String(subAddress, StandardCharsets.UTF_8);
  }

  /**
   * Returns the ISDN subaddress as a string, escaped for RR textual representation, or {@code null}
   * if there is none.
   */
  public String getSubAddress() {
    return getSubAddress(true);
  }

  /**
   * Returns the ISDN subaddress as a raw byte-array, or {@code null} if there is none.
   *
   * @since 3.6.5
   */
  public byte[] getSubAddressAsByteArray() {
    return subAddress;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeCountedString(address);
    if (subAddress != null) {
      out.writeCountedString(subAddress);
    }
  }

  @Override
  protected String rrToString() {
    StringBuilder sb = new StringBuilder();
    sb.append(byteArrayToString(address, true));
    if (subAddress != null) {
      sb.append(" ");
      sb.append(byteArrayToString(subAddress, true));
    }
    return sb.toString();
  }
}
