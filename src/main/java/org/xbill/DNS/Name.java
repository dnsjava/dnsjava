// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.io.IOException;
import java.io.Serializable;
import java.util.Arrays;
import lombok.extern.slf4j.Slf4j;

/**
 * A representation of a domain name. It may either be absolute (fully qualified) or relative.
 * Instances of this class are immutable and thread-safe. Subclasses are responsible for their own
 * state and overridden methods.
 *
 * @author Brian Wellington
 */
@Slf4j
public class Name implements Comparable<Name>, Serializable {
  private static final long serialVersionUID = 4041325258487200956L;

  private static final int LABEL_NORMAL = 0;
  private static final int LABEL_COMPRESSION = 0xC0;
  private static final int LABEL_MASK = 0xC0;

  /* The name data */
  private final byte[] nameBytes;

  /* Effectively an 8 byte array, where the bytes store per-label offsets. */
  private final long offsets;

  /* Precomputed hashcode. */
  private final int hashcode;

  /* The number of labels in this name. */
  private final int labels;

  private final boolean isAbsolute;

  private static final byte[] emptyLabel = {(byte) 0};
  private static final byte[] wildLabel = {(byte) 1, (byte) '*'};

  /** The root name. */
  public static final Name root;

  /** The root name. */
  public static final Name empty;

  /** The maximum length of a Name. */
  static final int MAXNAME = 255;

  /** The maximum length of a label a Name. */
  private static final int MAXLABEL = 63;

  /** The maximum number of cached offsets, the first offset (always zero) is not stored. */
  private static final int MAXOFFSETS = 9;

  // Chosen by modeling allocations for distinct names from Cisco Umbrella and Tranco top-1m lists.
  private static final int INITIAL_WIRE_CAPACITY = 32;
  private static final int LONG_FIRST_LABEL_THRESHOLD = 56;

  /* Used to efficiently convert bytes to lowercase */
  private static final byte[] lowercase = new byte[256];

  static {
    for (int i = 0; i < lowercase.length; i++) {
      if (i < 'A' || i > 'Z') {
        lowercase[i] = (byte) i;
      } else {
        lowercase[i] = (byte) (i - 'A' + 'a');
      }
    }

    root = new Name(emptyLabel, 1, true);
    empty = new Name(emptyLabel, 0, false);
  }

  private Name(byte[] name, int labels, boolean isAbsolute) {
    this.nameBytes = name;
    this.labels = labels;
    this.offsets = calculateOffsets(name, labels);
    this.hashcode = calculateHash(name);
    this.isAbsolute = isAbsolute;
  }

  private Name(Name source) {
    this.nameBytes = source.nameBytes;
    this.labels = source.labels;
    this.offsets = source.offsets;
    this.hashcode = source.hashcode;
    this.isAbsolute = source.isAbsolute;
  }

  private int offset(int n) {
    if (n == 0) {
      return 0;
    }

    if (n < 1 || n >= labels) {
      throw new IllegalArgumentException("label out of range");
    }

    if (n < MAXOFFSETS) {
      int shift = 8 * (n - 1);
      return (int) (offsets >>> shift) & 0xFF;
    }

    int pos = (int) (offsets >>> (8 * (MAXOFFSETS - 2))) & 0xFF;
    for (int i = MAXOFFSETS - 1; i < n; i++) {
      pos += nameBytes[pos] + 1;
    }

    return pos;
  }

  private static long calculateOffsets(byte[] name, int labels) {
    int offset = 0;
    long offsets = 0;
    for (int n = 0; n < labels && n < MAXOFFSETS; n++) {
      int shift = 8 * (n - 1);
      offsets |= (long) offset << shift;
      offset += name[offset] + 1;
    }

    return offsets;
  }

  private static int calculateHash(byte[] name) {
    int code = 0;
    for (byte b : name) {
      code += (code << 3) + (lowercase[b & 0xFF] & 0xFF);
    }

    return code;
  }

  /**
   * Create a new name from a string and an origin. This does not automatically make the name
   * absolute; it will be absolute if it has a trailing dot or an absolute origin is appended.
   *
   * @param s The string to be converted.
   * @param origin If the name is not absolute, the origin to be appended.
   * @throws TextParseException The name is invalid.
   */
  public Name(String s, Name origin) throws TextParseException {
    this(fromString(s, origin));
  }

  /**
   * Create a new name from a string and an origin. This does not automatically make the name
   * absolute; it will be absolute if it has a trailing dot or an absolute origin is appended. This
   * is identical to the constructor, except that it will avoid creating new objects in some cases.
   *
   * @param s The string to be converted.
   * @param origin If the name is not absolute, the origin to be appended.
   * @throws TextParseException The name is invalid.
   */
  public static Name fromString(String s, Name origin) throws TextParseException {
    if (s == null) {
      throw new TextParseException("empty name");
    }

    switch (s) {
      case "":
        throw new TextParseException("empty name");
      case "@":
        return origin == null ? empty : origin;
      case ".": // full stop
        return root;
    }

    // Escapes can only shorten the wire representation
    int capacity = s.length() + 1;
    if (origin != null && !s.endsWith(".")) {
      capacity += origin.nameBytes.length;
    }

    byte[] name = new byte[Math.min(capacity, MAXNAME)];
    int labels = 1;
    int labelStart = 0;
    int labelLength = 0;
    boolean escaped = false;
    int digits = 0;
    int intval = 0;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c > 0xff) {
        throw new TextParseException(s, "Illegal character in name");
      }

      if (escaped) {
        if (c >= '0' && c <= '9') {
          digits++;
          intval *= 10;
          intval += c - '0';
          if (intval > 255) {
            throw new TextParseException(s, "bad escape");
          }
          if (digits < 3) {
            continue;
          }
          c = (char) intval;
        } else if (digits > 0) {
          throw new TextParseException(s, "bad escape");
        }
        escaped = false;
      } else if (c == '\\') {
        escaped = true;
        digits = 0;
        intval = 0;
        continue;
      } else if (c == '.') {
        if (labelLength == 0) {
          throw new TextParseException(s, "invalid empty label");
        }

        name[labelStart] = (byte) labelLength;
        labelStart += 1 + labelLength;
        labelLength = 0;
        labels++;
        continue;
      }

      labelLength++;
      if (labelLength > MAXLABEL) {
        throw new TextParseException(s, "label too long");
      }

      if (labelStart + labelLength >= MAXNAME) {
        throw new TextParseException(s, "Name too long");
      }
      name[labelStart + labelLength] = (byte) c;
    }

    if (digits > 0 && digits < 3 || escaped) {
      throw new TextParseException(s, "bad escape");
    }

    boolean absolute = labelLength == 0;
    boolean appendOrigin = !absolute && origin != null;
    int prefixLength = labelStart + 1 + labelLength;
    int length = prefixLength;
    if (appendOrigin) {
      length += origin.nameBytes.length;
      absolute = origin.isAbsolute;
    }

    // A relative name that is MAXNAME octets long is a strange and wonderful thing.
    // Not technically in violation, but it can not be used for queries as it needs
    // to be made absolute by appending at the very least the empty label at the
    // end, which there is no room for. To make life easier for everyone, let's only
    // allow Names that are MAXNAME long if they are absolute.
    if (length > MAXNAME || length == MAXNAME && !absolute) {
      throw new TextParseException(s, "Name too long");
    }

    name[labelStart] = (byte) labelLength;
    if (length != name.length) {
      name = Arrays.copyOf(name, length);
    }

    if (appendOrigin) {
      System.arraycopy(origin.nameBytes, 0, name, prefixLength, origin.nameBytes.length);
      labels += origin.labels;
    }

    return new Name(name, labels, absolute);
  }

  /**
   * Create a new name from a string. This does not automatically make the name absolute; it will be
   * absolute if it has a trailing dot.
   *
   * @param s The string to be converted.
   * @throws TextParseException The name is invalid.
   */
  public Name(String s) throws TextParseException {
    this(s, null);
  }

  /**
   * Create a new name from a string. This does not automatically make the name absolute; it will be
   * absolute if it has a trailing dot. This is identical to the constructor, except that it will
   * avoid creating new objects in some cases.
   *
   * @param s The string to be converted.
   * @throws TextParseException The name is invalid.
   */
  public static Name fromString(String s) throws TextParseException {
    return fromString(s, null);
  }

  /**
   * Create a new name from a constant string. This should only be used when the name is known to be
   * good - that is, when it is constant.
   *
   * @param s The string to be converted.
   * @throws IllegalArgumentException The name is invalid.
   */
  public static Name fromConstantString(String s) {
    try {
      return fromString(s, null);
    } catch (TextParseException e) {
      throw new IllegalArgumentException("Invalid name '" + s + "'");
    }
  }

  /**
   * Create a new name from DNS a wire format message.
   *
   * @param in A stream containing the DNS message which is currently positioned at the start of the
   *     name to be read.
   */
  public Name(DNSInput in) throws WireParseException {
    int len;
    int pos;
    boolean done = false;
    byte[] name = Utils.EMPTY_BYTES;
    int length = 0;
    int parsedLabels = 0;
    boolean savedState = false;

    while (!done) {
      len = in.readU8();
      switch (len & LABEL_MASK) {
        case LABEL_NORMAL:
          if (length + len + 1 > MAXNAME) {
            throw new NameTooLongException();
          }

          if (length + len + 1 > name.length) {
            // A very long first label makes further growth likely.
            int initialWireCapacity =
                len >= LONG_FIRST_LABEL_THRESHOLD
                    ? MAXNAME
                    : Math.max(INITIAL_WIRE_CAPACITY, len + 1);
            int capacity =
                name.length == 0
                    ? initialWireCapacity
                    : Math.min(MAXNAME, Math.max(name.length * 2, length + len + 1));
            name = Arrays.copyOf(name, capacity);
          }

          if (len != 0) {
            in.readByteArray(name, length + 1, len);
          }

          name[length++] = (byte) len;
          length += len;
          parsedLabels++;
          done = len == 0;
          break;

        case LABEL_COMPRESSION:
          pos = in.readU8();
          pos += (len & ~LABEL_MASK) << 8;
          log.trace("currently {}, pointer to {}", in.current(), pos);

          if (pos >= in.current() - 2) {
            throw new WireParseException("bad compression");
          }

          if (!savedState) {
            in.save();
            savedState = true;
          }

          in.jump(pos);
          if (log.isTraceEnabled()) {
            log.trace(
                "current name '{}', seeking to {}",
                new Name(Arrays.copyOf(name, length), parsedLabels, false),
                pos);
          }

          break;
        default:
          throw new WireParseException("bad label type");
      }
    }

    if (savedState) {
      in.restore();
    }

    // An overridden readByteArray can retain the array it receives
    this.nameBytes =
        name.length == length && in.getClass() == DNSInput.class
            ? name
            : Arrays.copyOf(name, length);
    this.labels = parsedLabels;
    this.offsets = calculateOffsets(nameBytes, parsedLabels);
    this.hashcode = calculateHash(nameBytes);
    this.isAbsolute = calculateIsAbsolute();
  }

  /**
   * Create a new name from DNS wire format.
   *
   * @param b A byte array containing the wire format of the name.
   */
  public Name(byte[] b) throws IOException {
    this(new DNSInput(b));
  }

  /**
   * Create a new name by removing labels from the beginning of an existing Name.
   *
   * @param src An existing Name.
   * @param n The number of labels to remove from the beginning in the copy.
   */
  public Name(Name src, int n) {
    this(removeLabels(src, n));
  }

  private static Name removeLabels(Name src, int n) {
    if (n > src.labels) {
      throw new IllegalArgumentException("attempted to remove too many labels");
    }
    if (n == src.labels) {
      return empty;
    }

    return new Name(
        Arrays.copyOfRange(src.nameBytes, src.offset(n), src.nameBytes.length),
        src.labels - n,
        src.isAbsolute);
  }

  /**
   * Creates a new name by concatenating two existing names. If the {@code prefix} name is absolute
   * {@code prefix} is returned unmodified.
   *
   * @param prefix The prefix name. Must be relative.
   * @param suffix The suffix name.
   * @return The concatenated name.
   * @throws NameTooLongException The name is too long.
   */
  public static Name concatenate(Name prefix, Name suffix) throws NameTooLongException {
    if (prefix.isAbsolute) {
      return prefix;
    }
    int prefixLength = prefix.nameBytes.length;
    int length = prefixLength + suffix.nameBytes.length;
    if (length > MAXNAME) {
      throw new NameTooLongException();
    }
    byte[] name = Arrays.copyOf(prefix.nameBytes, length);
    System.arraycopy(suffix.nameBytes, 0, name, prefixLength, suffix.nameBytes.length);
    return new Name(name, prefix.labels + suffix.labels, suffix.isAbsolute);
  }

  /**
   * If this name is a subdomain of origin, return a new name relative to origin with the same
   * value. Otherwise, return the existing name.
   *
   * @param origin The origin to remove.
   * @return The possibly relativized name.
   */
  public Name relativize(Name origin) {
    if (origin == null || !subdomain(origin)) {
      return this;
    }
    int length = length() - origin.length();
    return new Name(Arrays.copyOf(nameBytes, length), labels - origin.labels, false);
  }

  /**
   * Generates a new Name with the first {@code n} labels replaced by a wildcard.
   *
   * @param n The number of labels to replace by the wildcard.
   * @return The wildcard name.
   */
  public Name wild(int n) {
    if (n < 1) {
      throw new IllegalArgumentException("must replace 1 or more labels");
    }
    int start = offset(n);
    int suffixLength = nameBytes.length - start;
    byte[] name = Arrays.copyOf(wildLabel, wildLabel.length + suffixLength);
    System.arraycopy(nameBytes, start, name, wildLabel.length, suffixLength);
    return new Name(name, 1 + labels - n, isAbsolute);
  }

  /**
   * Returns a canonicalized version of the Name (all lowercase). This may be the same name, if the
   * input Name is already canonical.
   */
  public Name canonicalize() {
    boolean canonical = true;
    for (byte b : nameBytes) {
      if (lowercase[b & 0xFF] != b) {
        canonical = false;
        break;
      }
    }
    if (canonical) {
      return this;
    }

    byte[] canonicalName = new byte[length()];
    for (int i = 0; i < canonicalName.length; i++) {
      canonicalName[i] = lowercase[nameBytes[i] & 0xFF];
    }
    return new Name(canonicalName, labels, isAbsolute);
  }

  /**
   * Generates a new Name to be used when following a DNAME.
   *
   * @param dname The DNAME record to follow.
   * @return The constructed name or {@code null} if this Name is not a subdomain of the {@code
   *     dname} name.
   * @throws NameTooLongException The resulting name is too long.
   */
  public Name fromDNAME(DNAMERecord dname) throws NameTooLongException {
    Name dnameOwner = dname.getName();
    Name dnameTarget = dname.getTarget();
    if (!subdomain(dnameOwner)) {
      return null;
    }

    int plabels = labels - dnameOwner.labels;
    int plength = length() - dnameOwner.length();
    int dlength = dnameTarget.length();

    if (plength + dlength > MAXNAME) {
      throw new NameTooLongException();
    }

    if (plabels == 0 && plength == 0 && dlength == dnameTarget.nameBytes.length) {
      return new Name(dnameTarget);
    }

    byte[] newName = new byte[plength + dlength];
    System.arraycopy(nameBytes, 0, newName, 0, Math.min(plength, nameBytes.length));
    System.arraycopy(dnameTarget.nameBytes, 0, newName, plength, dlength);
    return new Name(newName, plabels + dnameTarget.labels, dnameTarget.isAbsolute);
  }

  /** Is this name a wildcard? */
  public boolean isWild() {
    if (labels == 0) {
      return false;
    }

    return nameBytes[0] == (byte) 1 && nameBytes[1] == (byte) '*';
  }

  /** Is this name absolute? */
  public boolean isAbsolute() {
    return isAbsolute;
  }

  private boolean calculateIsAbsolute() {
    if (labels == 0) {
      return false;
    }

    return nameBytes[offset(labels - 1)] == 0;
  }

  /** The length of the name (in bytes). */
  public short length() {
    if (labels == 0) {
      return 0;
    }

    return (short) nameBytes.length;
  }

  /** The number of labels in the name. */
  public int labels() {
    return labels;
  }

  /** Returns {@code true} if this {@link Name} a subdomain or equal to {@code domain}. */
  public boolean subdomain(Name domain) {
    int dlabels = domain.labels;
    if (dlabels > labels) {
      return false;
    }

    if (dlabels == labels) {
      return equals(domain);
    }

    return domain.equals(nameBytes, offset(labels - dlabels));
  }

  private void appendLabel(StringBuilder sb, int pos) {
    int len = nameBytes[pos++];
    for (int i = pos; i < pos + len; i++) {
      int b = nameBytes[i] & 0xFF;
      if (b <= 0x20 || b >= 0x7f) {
        sb.append('\\');
        if (b < 10) {
          sb.append("00");
        } else if (b < 100) {
          sb.append('0');
        }
        sb.append(b);
      } else if (b == '"' || b == '(' || b == ')' || b == '.' || b == ';' || b == '\\' || b == '@'
          || b == '$') {
        sb.append('\\');
        sb.append((char) b);
      } else {
        sb.append((char) b);
      }
    }
  }

  /**
   * Convert a Name to a String.
   *
   * @param omitFinalDot If {@code true}, and the name is absolute, omit the final dot.
   * @return The representation of this name as a (printable) String.
   */
  public String toString(boolean omitFinalDot) {
    if (labels == 0) {
      return "@";
    } else if (nameBytes[0] == 0) {
      return ".";
    }

    StringBuilder sb = new StringBuilder(nameBytes.length - 1);
    int pos = 0;
    for (int label = 0; label < labels; label++) {
      int len = nameBytes[pos];
      if (len == 0) {
        if (!omitFinalDot) {
          sb.append('.');
        }
        break;
      }
      if (label > 0) {
        sb.append('.');
      }
      appendLabel(sb, pos);
      pos += 1 + len;
    }

    return sb.toString();
  }

  /**
   * Convert a Name to a String.
   *
   * @return The representation of this name as a (printable) String.
   */
  @Override
  public String toString() {
    return toString(false);
  }

  /**
   * Retrieve the nth label of a Name. This makes a copy of the label; changing this does not change
   * the Name. The returned byte array includes the label length as the first byte.
   *
   * @param n The label to be retrieved. The first label is 0.
   */
  public byte[] getLabel(int n) {
    int pos = offset(n);
    byte len = (byte) (nameBytes[pos] + 1);
    return Arrays.copyOfRange(nameBytes, pos, pos + len);
  }

  /**
   * Convert the nth label in a Name to a String.
   *
   * @param n The label to be converted to a (printable) String. The first label is 0.
   */
  public String getLabelString(int n) {
    int pos = offset(n);
    StringBuilder sb = new StringBuilder(nameBytes[pos]);
    appendLabel(sb, pos);
    return sb.toString();
  }

  /**
   * Emit a Name in DNS wire format.
   *
   * @param out The output stream containing the DNS message.
   * @param c The compression context, or {@code null} of no compression is desired.
   * @throws IllegalArgumentException The name is not absolute.
   */
  public void toWire(DNSOutput out, Compression c) {
    if (!isAbsolute) {
      throw new IllegalArgumentException("toWire() called on non-absolute name");
    }

    for (int i = 0; i < labels - 1; i++) {
      Name tname;
      if (i == 0) {
        tname = this;
      } else {
        tname = new Name(this, i);
      }

      int pos = -1;
      if (c != null) {
        pos = c.get(tname);
      }

      if (pos >= 0) {
        pos |= LABEL_MASK << 8;
        out.writeU16(pos);
        return;
      } else {
        if (c != null) {
          c.add(out.current(), tname);
        }

        int off = offset(i);
        byte[] label = Arrays.copyOfRange(nameBytes, off, off + nameBytes[off] + 1);
        out.writeByteArray(label, 0, label.length);
      }
    }

    out.writeU8(0);
  }

  /**
   * Emit a Name in DNS wire format.
   *
   * @throws IllegalArgumentException The name is not absolute.
   */
  public byte[] toWire() {
    DNSOutput out = new DNSOutput();
    toWire(out, null);
    return out.toByteArray();
  }

  /**
   * Emit a Name in canonical DNS wire format (all lowercase).
   *
   * @param out The output stream to which the message is written.
   */
  public void toWireCanonical(DNSOutput out) {
    byte[] b = toWireCanonical();
    out.writeByteArray(b);
  }

  /**
   * Emit a Name in canonical DNS wire format (all lowercase).
   *
   * @return The canonical form of the name.
   */
  public byte[] toWireCanonical() {
    if (labels == 0) {
      return Utils.EMPTY_BYTES;
    }

    byte[] b = new byte[nameBytes.length];
    for (int i = 0; i < nameBytes.length; i++) {
      b[i] = lowercase[nameBytes[i] & 0xFF];
    }

    return b;
  }

  /**
   * Emit a Name in DNS wire format.
   *
   * @param out The output stream containing the DNS message.
   * @param c The compression context, or {@code null} of no compression is desired.
   * @param canonical If {@code true}, emit the name in canonicalized form (all lowercase).
   * @throws IllegalArgumentException The name is not absolute.
   */
  public void toWire(DNSOutput out, Compression c, boolean canonical) {
    if (canonical) {
      toWireCanonical(out);
    } else {
      toWire(out, c);
    }
  }

  private boolean equals(byte[] b, int bpos) {
    int pos = 0;
    for (int i = 0; i < labels; i++) {
      if (nameBytes[pos] != b[bpos]) {
        return false;
      }

      int len = nameBytes[pos++];
      bpos++;
      for (int j = 0; j < len; j++) {
        if (lowercase[nameBytes[pos++] & 0xFF] != lowercase[b[bpos++] & 0xFF]) {
          return false;
        }
      }
    }

    return true;
  }

  /** Are these two Names equivalent? */
  @Override
  public boolean equals(Object arg) {
    if (arg == this) {
      return true;
    }

    if (!(arg instanceof Name)) {
      return false;
    }

    Name other = (Name) arg;
    if (other.labels != labels
        || other.isAbsolute != isAbsolute
        || other.offsets != offsets
        || other.hashcode != hashcode) {
      return false;
    }

    return equals(other.nameBytes, 0);
  }

  /** Computes a hash code based on the value. */
  @Override
  public int hashCode() {
    return hashcode;
  }

  /**
   * Compares this Name to another Object.
   *
   * @param arg The name to be compared.
   * @return The value 0 if the argument is a name equivalent to this name; a value less than 0 if
   *     the argument is less than this name in the canonical ordering, and a value greater than 0
   *     if the argument is greater than this name in the canonical ordering.
   * @throws ClassCastException if the argument is not a Name.
   */
  @Override
  public int compareTo(Name arg) {
    if (this == arg) {
      return 0;
    }

    int alabels = arg.labels;
    int compares = Math.min(labels, alabels);

    for (int i = 1; i <= compares; i++) {
      int start = offset(labels - i);
      int astart = arg.offset(alabels - i);
      int length = nameBytes[start];
      int alength = arg.nameBytes[astart];
      for (int j = 0; j < length && j < alength; j++) {
        int n =
            (lowercase[nameBytes[j + start + 1] & 0xFF] & 0xFF)
                - (lowercase[arg.nameBytes[j + astart + 1] & 0xFF] & 0xFF);
        if (n != 0) {
          return n;
        }
      }

      if (length != alength) {
        return length - alength;
      }
    }

    return labels - alabels;
  }
}
