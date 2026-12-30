// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * PvD configuration available at the well-known path.
 *
 * <p>Presence of this valueless parameter indicates that Provisioning Domain configuration can be
 * retrieved from the service's well-known location.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc10088.html#section-2.1">RFC 10088, Section
 *     2.1</a>
 */
public final class SvcbParameterPvd extends SVCBBase.ParameterBase {
  /** Creates an empty pvd marker parameter. */
  public SvcbParameterPvd() {
    // Marker class, nothing to initialize
  }

  @Override
  public int getKey() {
    return SVCBBase.PVD;
  }

  @Override
  public void fromWire(byte[] bytes) throws WireParseException {
    if (bytes != null && bytes.length != 0) {
      throw new WireParseException("No value can be specified for pvd");
    }
  }

  @Override
  public void fromString(String string) throws TextParseException {
    if (string != null && !string.isEmpty()) {
      throw new TextParseException("No value can be specified for pvd");
    }
  }

  @Override
  public byte[] toWire() {
    return Utils.EMPTY_BYTES;
  }

  @Override
  public String toString() {
    return "";
  }
}
