// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

/**
 * Delegation synchronization discovery record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9859">RFC 9859</a>
 * @since 3.7.2
 */
public class DSYNCRecord extends Record {
  /** Delegation synchronization schemes. */
  public static class Schemes {
    private Schemes() {}

    /** The NOTIFY synchronization scheme. */
    public static final int NOTIFY = 1;

    private static final Mnemonic schemes = new Mnemonic("DSYNC Schemes", Mnemonic.CASE_UPPER);

    static {
      schemes.setMaximum(0xFF);
      schemes.setNumericAllowed(true);
      schemes.add(NOTIFY, "NOTIFY");
    }

    /** Converts a scheme code into its textual representation. */
    public static String string(int scheme) {
      return schemes.getText(scheme);
    }

    /**
     * Converts a scheme name or a numeric value in the range 0..255 to its code.
     *
     * @return the scheme code, or -1 if the input is invalid.
     */
    public static int value(String text) {
      return schemes.getValue(text);
    }
  }

  private int rrType;
  private int scheme;
  private int port;
  private Name target;

  DSYNCRecord() {}

  /**
   * Creates a DSYNC record.
   *
   * @param rrType the synchronized RR type.
   * @param scheme the synchronization scheme.
   * @param port the service port.
   * @param target the service target name.
   */
  public DSYNCRecord(
      Name name, int dclass, long ttl, int rrType, int scheme, int port, Name target) {
    super(name, Type.DSYNC, dclass, ttl);
    this.rrType = checkU16("rrType", rrType);
    this.scheme = checkU8("scheme", scheme);
    this.port = checkU16("port", port);
    this.target = checkName("target", target);
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    rrType = in.readU16();
    scheme = in.readU8();
    port = in.readU16();
    target = new Name(in);
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    rrType = Type.value(st.getString());
    if (rrType < 0) {
      throw st.exception("invalid DSYNC RR type");
    }

    scheme = Schemes.value(st.getString());
    if (scheme < 0) {
      throw st.exception("invalid DSYNC scheme");
    }

    port = st.getUInt16();
    target = st.getName(origin);
  }

  @Override
  protected String rrToString() {
    return Type.string(rrType) + " " + Schemes.string(scheme) + " " + port + " " + target;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU16(rrType);
    out.writeU8(scheme);
    out.writeU16(port);
    target.toWire(out, null, canonical);
  }

  /** Returns the synchronized RR type. */
  public int getRRType() {
    return rrType;
  }

  /** Returns the synchronization scheme. */
  public int getScheme() {
    return scheme;
  }

  /** Returns the service port. */
  public int getPort() {
    return port;
  }

  /** Returns the service target. */
  public Name getTarget() {
    return target;
  }
}
