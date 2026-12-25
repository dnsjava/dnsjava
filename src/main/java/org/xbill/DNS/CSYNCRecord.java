// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

/**
 * Child-to-parent synchronization record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7477">RFC 7477</a>
 * @since 3.7.2
 */
public class CSYNCRecord extends Record {
  private long serial;
  private int flags;
  private TypeBitmap types;

  CSYNCRecord() {}

  /**
   * Creates a CSYNC record.
   *
   * @param serial the SOA serial number.
   * @param flags the CSYNC flags.
   * @param types the RR types to synchronize.
   */
  public CSYNCRecord(Name name, int dclass, long ttl, long serial, int flags, int[] types) {
    super(name, Type.CSYNC, dclass, ttl);
    if (!Utils.isUInt32(serial)) {
      throw new IllegalArgumentException("serial out of range for 32 bit value");
    }

    this.serial = serial;
    this.flags = checkU16("flags", flags);
    this.types = new TypeBitmap(types);
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    serial = in.readU32();
    flags = in.readU16();
    types = new TypeBitmap(in);
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    serial = st.getUInt32();
    flags = st.getUInt16();
    types = new TypeBitmap(st);
  }

  @Override
  protected String rrToString() {
    String typeString = types.toString();
    return serial + " " + flags + (typeString.isEmpty() ? "" : " " + typeString);
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU32(serial);
    out.writeU16(flags);
    types.toWire(out);
  }

  /** Returns the SOA serial number. */
  public long getSerial() {
    return serial;
  }

  /** Returns the flags. */
  public int getFlags() {
    return flags;
  }

  /** Returns the RR types to synchronize. */
  public int[] getTypes() {
    return types.toArray();
  }

  /** Returns whether the record contains a type. */
  public boolean hasType(int type) {
    return types.contains(type);
  }
}
