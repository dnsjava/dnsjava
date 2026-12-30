// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.Serializable;
import lombok.experimental.UtilityClass;
import org.xbill.DNS.utils.base16;

/**
 * EDNS ZONEVERSION option.
 *
 * <p>This option requests or returns a zone version together with the labels below the zone origin
 * and the version type.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9660.html#section-2">RFC 9660, Section 2</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9660.html#section-4">RFC 9660, Section 4</a>
 */
public final class EdnsZoneVersionOption extends EDNSOption {
  private static final Mnemonic TYPES_MNEMONIC =
      new Mnemonic("ZONEVERSION Types", Mnemonic.CASE_UPPER);

  @UtilityClass
  public static class Types {
    public static final int SOA_SERIAL = 0;

    static {
      TYPES_MNEMONIC.setMaximum(0xff);
      TYPES_MNEMONIC.add(SOA_SERIAL, "SOA-SERIAL");
    }

    /** Converts a zone version type into its textual representation. */
    public static String string(int type) {
      return TYPES_MNEMONIC.getText(type);
    }

    /**
     * Converts a textual representation of a zone version type into its numeric code. Integers in
     * the range 0..255 are also accepted.
     *
     * @param s The textual representation of the zone version type.
     * @return The zone version code, or -1 on error.
     */
    public static int value(String s) {
      return TYPES_MNEMONIC.getValue(s);
    }
  }

  private ZoneVersionOptionResponse response;

  /** Creates an empty ZONEVERSION request. */
  public EdnsZoneVersionOption() {
    super(Code.ZONEVERSION);
  }

  /**
   * Creates a ZONEVERSION response.
   *
   * @param labelCount the number of labels below the zone origin included in the version
   *     calculation
   * @param type the zone version encoding type
   * @param version the encoded zone version
   */
  public EdnsZoneVersionOption(int labelCount, int type, byte[] version) {
    this();
    response = new ZoneVersionOptionResponse(labelCount, type, version);
  }

  /**
   * Reports whether this option is a ZONEVERSION request.
   *
   * @return {@code true} if no response data is present
   */
  public boolean isRequest() {
    return response == null;
  }

  /**
   * Returns the zone version response data.
   *
   * @return the label count, version type, and version value, or {@code null} for a request
   */
  public ZoneVersionOptionResponse getResponse() {
    return response;
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    if (in.remaining() == 0) {
      response = null;
      return;
    }

    if (in.remaining() < 2) {
      throw new WireParseException("ZONEVERSION response must contain label count and type");
    }

    int labelCount = in.readU8();
    int type = in.readU8();
    byte[] version = in.readByteArray();
    if (type == Types.SOA_SERIAL && version.length != 4) {
      throw new WireParseException(
          Types.string(type) + " ZONEVERSION must contain 4 version bytes");
    }

    response = new ZoneVersionOptionResponse(labelCount, type, version);
  }

  @Override
  void optionToWire(DNSOutput out) {
    if (response != null) {
      out.writeU8(response.labelCount);
      out.writeU8(response.type);
      out.writeByteArray(response.version);
    }
  }

  @Override
  String optionToString() {
    if (response == null) {
      return "-";
    }

    return response.toString();
  }

  public static class ZoneVersionOptionResponse implements Serializable {
    private final int labelCount;
    private final int type;
    private final byte[] version;

    private ZoneVersionOptionResponse(int labelCount, int type, byte[] version) {
      this.labelCount = Record.checkU8("label count", labelCount);
      this.type = Record.checkU8("type", type);
      if (type == Types.SOA_SERIAL && (version == null || version.length != 4)) {
        throw new IllegalArgumentException("SOA-SERIAL version must contain 4 bytes");
      }

      this.version = Record.checkByteArrayLength("version", version, 0xFFFF);
    }

    /**
     * Returns the number of labels below the zone origin used for the version.
     *
     * @return the label count
     */
    public int getLabelCount() {
      return labelCount;
    }

    /**
     * Returns the encoding type of the zone version.
     *
     * @return the zone version type
     */
    public int getType() {
      return type;
    }

    /**
     * Returns a copy of the encoded zone version.
     *
     * @return the zone version octets
     */
    public byte[] getVersion() {
      return version.clone();
    }

    /**
     * Returns the SOA serial number encoded in SOA-SERIAL format.
     *
     * @return the 32-bit SOA serial value
     * @throws IllegalStateException if the {@link #getType()} is not {@link Types#SOA_SERIAL}.
     */
    public long getSoaSerial() {
      if (type != Types.SOA_SERIAL) {
        throw new IllegalStateException("Type is not SOA-SERIAL");
      }

      return ((long) (version[0] & 0xff) << 24)
          | ((long) (version[1] & 0xff) << 16)
          | ((long) (version[2] & 0xff) << 8)
          | (version[3] & 0xff);
    }

    @Override
    public String toString() {
      if (type == Types.SOA_SERIAL) {
        return Types.string(type) + " " + getSoaSerial();
      }

      return labelCount + " " + type + " " + base16.toString(version);
    }
  }
}
