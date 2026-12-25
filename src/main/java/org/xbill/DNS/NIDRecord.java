// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

/**
 * Node Identifier record for ILNP.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
 * @since 3.7.2
 */
public class NIDRecord extends ILNPRecord {
  private long nodeId;

  NIDRecord() {}

  /**
   * Creates an NID record.
   *
   * @param preference the relative preference.
   * @param nodeId the 64-bit node identifier.
   */
  public NIDRecord(Name name, int dclass, long ttl, int preference, long nodeId) {
    super(name, Type.NID, dclass, ttl, preference);
    this.nodeId = nodeId;
  }

  @Override
  protected void rrFromWireData(DNSInput in) throws IOException {
    nodeId = (in.readU32() << 32) | in.readU32();
  }

  @Override
  protected void rdataFromStringData(Tokenizer st, Name origin) throws IOException {
    nodeId = parse64BitHex(st.getString(), st);
  }

  @Override
  protected String ilnpDataToString() {
    return format64BitHex(nodeId);
  }

  @Override
  protected void rrToWireData(DNSOutput out, Compression c, boolean canonical) {
    out.writeU32(nodeId >>> 32);
    out.writeU32(nodeId & 0xFFFFFFFFL);
  }

  /** Returns the node identifier. */
  public long getNodeId() {
    return nodeId;
  }
}
