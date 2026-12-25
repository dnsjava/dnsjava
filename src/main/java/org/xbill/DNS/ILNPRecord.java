// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

abstract class ILNPRecord extends Record {
  private int preference;

  protected ILNPRecord() {}

  protected ILNPRecord(Name name, int type, int dclass, long ttl, int preference) {
    super(name, type, dclass, ttl);
    this.preference = checkU16("preference", preference);
  }

  @Override
  protected final void rrFromWire(DNSInput in) throws IOException {
    preference = in.readU16();
    rrFromWireData(in);
  }

  @Override
  protected final void rdataFromString(Tokenizer st, Name origin) throws IOException {
    preference = st.getUInt16();
    rdataFromStringData(st, origin);
  }

  @Override
  protected final String rrToString() {
    return preference + " " + ilnpDataToString();
  }

  @Override
  protected final void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU16(preference);
    rrToWireData(out, c, canonical);
  }

  public final int getPreference() {
    return preference;
  }

  protected abstract void rrFromWireData(DNSInput in) throws IOException;

  protected abstract void rdataFromStringData(Tokenizer st, Name origin) throws IOException;

  protected abstract String ilnpDataToString();

  protected abstract void rrToWireData(DNSOutput out, Compression c, boolean canonical);

  protected static long parse64BitHex(String value, Tokenizer st) throws IOException {
    if (value == null || !value.matches("[0-9A-Fa-f]{4}(:[0-9A-Fa-f]{4}){3}")) {
      throw st.exception("invalid 64-bit hexadecimal value");
    }

    return Long.parseUnsignedLong(value.replace(":", ""), 16);
  }

  protected static String format64BitHex(long value) {
    String hex = String.format(java.util.Locale.ROOT, "%016x", value);
    return hex.substring(0, 4)
        + ":"
        + hex.substring(4, 8)
        + ":"
        + hex.substring(8, 12)
        + ":"
        + hex.substring(12, 16);
  }
}
