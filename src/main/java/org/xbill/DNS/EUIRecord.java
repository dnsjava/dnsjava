// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

abstract class EUIRecord extends Record {
  private byte[] address;

  protected EUIRecord() {}

  protected EUIRecord(Name name, int type, int dclass, long ttl, byte[] address, int length) {
    super(name, type, dclass, ttl);
    if (address == null || address.length != length) {
      throw new IllegalArgumentException("invalid EUI address length");
    }

    this.address = address.clone();
  }

  @Override
  protected final void rrFromWire(DNSInput in) throws IOException {
    address = in.readByteArray(addressLength());
  }

  @Override
  protected final void rdataFromString(Tokenizer st, Name origin) throws IOException {
    String value = st.getString();
    int length = addressLength();
    if (value.length() != length * 3 - 1) {
      throw st.exception("invalid EUI address");
    }

    address = new byte[length];
    for (int i = 0; i < length; i++) {
      int offset = i * 3;
      int hexUpper = Utils.hexDigit(value.charAt(offset));
      int hexLower = Utils.hexDigit(value.charAt(offset + 1));
      if ((i > 0 && value.charAt(offset - 1) != '-') || hexUpper < 0 || hexLower < 0) {
        throw st.exception("invalid EUI address");
      }

      address[i] = (byte) ((hexUpper << 4) | hexLower);
    }
  }

  @Override
  protected final String rrToString() {
    StringBuilder sb = new StringBuilder(address.length * 3 - 1);
    for (int i = 0; i < address.length; i++) {
      if (i > 0) {
        sb.append('-');
      }

      sb.append(String.format(java.util.Locale.ROOT, "%02x", address[i] & 0xFF));
    }

    return sb.toString();
  }

  @Override
  protected final void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeByteArray(address);
  }

  public final byte[] getAddress() {
    return address.clone();
  }

  protected abstract int addressLength();
}
