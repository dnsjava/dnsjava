// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.OptionalLong;

/**
 * EDNS Update Lease option.
 *
 * <p>This option carries the requested lease lifetime for a dynamic update and, optionally, for the
 * update key.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9664.html#section-4">RFC 9664, Section 4</a>
 */
public final class EdnsUpdateLeaseOption extends EDNSOption {
  private static final long KEY_LEASE_UNSET = -1;

  private long lease;
  private long keyLease = KEY_LEASE_UNSET;

  EdnsUpdateLeaseOption() {
    super(Code.UL);
  }

  /**
   * Creates an Update Lease option with a lease for the updated records.
   *
   * @param lease the requested lease lifetime in seconds
   */
  public EdnsUpdateLeaseOption(long lease) {
    super(Code.UL);
    this.lease = Record.checkU32("lease", lease);
  }

  /**
   * Creates an Update Lease option with separate record and key lease lifetimes.
   *
   * @param lease the requested lease lifetime for updated records, in seconds
   * @param keyLease the requested lease lifetime for the update key, in seconds
   */
  public EdnsUpdateLeaseOption(long lease, long keyLease) {
    this(lease);
    this.keyLease = Record.checkU32("key lease", keyLease);
  }

  /**
   * Returns the requested lease lifetime for the updated records.
   *
   * @return the record lease lifetime in seconds
   */
  public long getLease() {
    return lease;
  }

  /**
   * Returns the requested lease lifetime for the update key.
   *
   * @return the key lease lifetime in seconds, or empty when no key lease was supplied
   */
  public OptionalLong getKeyLease() {
    return keyLease == KEY_LEASE_UNSET ? OptionalLong.empty() : OptionalLong.of(keyLease);
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    lease = in.readU32();

    if (in.remaining() != 0 && in.remaining() != 4) {
      throw new WireParseException("Update key Lease data must be absent or contain 4 bytes");
    }

    keyLease = in.remaining() == 4 ? in.readU32() : KEY_LEASE_UNSET;
  }

  @Override
  void optionToWire(DNSOutput out) {
    out.writeU32(lease);
    if (keyLease != KEY_LEASE_UNSET) {
      out.writeU32(keyLease);
    }
  }

  @Override
  String optionToString() {
    return keyLease == KEY_LEASE_UNSET ? Long.toString(lease) : lease + " " + keyLease;
  }
}
