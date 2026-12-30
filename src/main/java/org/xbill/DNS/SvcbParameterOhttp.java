// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * Oblivious HTTP target marker.
 *
 * <p>Presence of this valueless parameter indicates that the service supports Oblivious HTTP.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9540.html#section-4">RFC 9540, Section 4</a>
 */
public final class SvcbParameterOhttp extends SVCBBase.ParameterBase {
  /** Creates an empty ohttp marker parameter. */
  public SvcbParameterOhttp() {
    // Marker class, nothing to initialize
  }

  @Override
  public int getKey() {
    return SVCBBase.OHTTP;
  }

  @Override
  public void fromWire(byte[] bytes) throws WireParseException {
    if (bytes != null && bytes.length != 0) {
      throw new WireParseException("No value can be specified for ohttp");
    }
  }

  @Override
  public void fromString(String string) throws TextParseException {
    if (string != null && !string.isEmpty()) {
      throw new TextParseException("No value can be specified for ohttp");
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
