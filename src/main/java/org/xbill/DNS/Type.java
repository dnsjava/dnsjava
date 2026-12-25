// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.util.HashMap;
import java.util.function.Supplier;

/**
 * Constants and functions relating to DNS Types.
 *
 * @author Brian Wellington
 */
public final class Type {

  /**
   * {@link ARecord Address}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int A = 1;

  /**
   * {@link NSRecord Name server}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int NS = 2;

  /**
   * {@link MDRecord Mail destination}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MD = 3;

  /**
   * {@link MFRecord Mail forwarder}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MF = 4;

  /**
   * {@link CNAMERecord Canonical name (alias)}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int CNAME = 5;

  /**
   * {@link SOARecord Start of authority}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int SOA = 6;

  /**
   * {@link MBRecord Mailbox domain name}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MB = 7;

  /**
   * {@link MGRecord Mail group member}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MG = 8;

  /**
   * {@link MRRecord Mail rename name}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MR = 9;

  /**
   * {@link NULLRecord Null record}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int NULL = 10;

  /**
   * {@link WKSRecord Well known services}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int WKS = 11;

  /**
   * {@link PTRRecord Domain name pointer}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int PTR = 12;

  /**
   * {@link HINFORecord Host information}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int HINFO = 13;

  /**
   * {@link MINFORecord Mailbox information}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MINFO = 14;

  /**
   * {@link MXRecord Mail routing information}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MX = 15;

  /**
   * {@link TXTRecord Text strings}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int TXT = 16;

  /**
   * {@link RPRecord Responsible person}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1183.html">RFC 1183</a>
   */
  public static final int RP = 17;

  /**
   * {@link AFSDBRecord AFS cell database}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1183.html">RFC 1183</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc5864.html">RFC 5864</a>
   */
  public static final int AFSDB = 18;

  /**
   * {@link X25Record X.25 calling address}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1183.html">RFC 1183</a>
   */
  public static final int X25 = 19;

  /**
   * {@link ISDNRecord ISDN calling address}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1183.html">RFC 1183</a>
   */
  public static final int ISDN = 20;

  /**
   * {@link RTRecord Router}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1183.html">RFC 1183</a>
   */
  public static final int RT = 21;

  /**
   * {@link NSAPRecord NSAP address}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1706.html">RFC 1706</a>
   */
  public static final int NSAP = 22;

  /**
   * {@link NSAP_PTRRecord Reverse NSAP address}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1706.html">RFC 1706</a>
   */
  public static final int NSAP_PTR = 23;

  /**
   * {@link SIGRecord Signature}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2536.html">RFC 2536</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2931.html">RFC 2931</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3110.html">RFC 3110</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   */
  public static final int SIG = 24;

  /**
   * {@link KEYRecord Key}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2536.html">RFC 2536</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2539.html">RFC 2539</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3110.html">RFC 3110</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   */
  public static final int KEY = 25;

  /**
   * {@link PXRecord X.400 mail mapping}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2163.html">RFC 2163</a>
   */
  public static final int PX = 26;

  /**
   * {@link GPOSRecord Geographical position}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1712.html">RFC 1712</a>
   */
  public static final int GPOS = 27;

  /**
   * {@link AAAARecord IPv6 address}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3596.html">RFC 3596</a>
   */
  public static final int AAAA = 28;

  /**
   * {@link LOCRecord Location}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1876.html">RFC 1876</a>
   */
  public static final int LOC = 29;

  /**
   * {@link NXTRecord Next valid name in zone}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2535.html">RFC 2535</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3755.html">RFC 3755</a>
   */
  public static final int NXT = 30;

  /**
   * DNS Resource Records for Nimrod Routing Architecture, Endpoint identifier.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/draft-ietf-nimrod-dns/">draft-ietf-nimrod-dns</a>
   */
  public static final int EID = 31;

  /**
   * DNS Resource Records for Nimrod Routing Architecture, Nimrod locator.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/draft-ietf-nimrod-dns/">draft-ietf-nimrod-dns</a>
   */
  public static final int NIMLOC = 32;

  /**
   * {@link SRVRecord Server selection}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2782.html">RFC 2782</a>
   */
  public static final int SRV = 33;

  /**
   * ATM address.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int ATMA = 34;

  /**
   * {@link NAPTRRecord Naming authority pointer}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3403.html">RFC 3403</a>
   */
  public static final int NAPTR = 35;

  /**
   * {@link KXRecord Key exchange}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2230.html">RFC 2230</a>
   */
  public static final int KX = 36;

  /**
   * {@link CERTRecord Certificate}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4398.html">RFC 4398</a>
   */
  public static final int CERT = 37;

  /**
   * {@link A6Record IPv6 address (historic)}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2874.html">RFC 2874</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3226.html">RFC 3226</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6563.html">RFC 6563</a>
   */
  public static final int A6 = 38;

  /**
   * {@link DNAMERecord Non-terminal name redirection}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6672.html">RFC 6672</a>
   */
  public static final int DNAME = 39;

  /**
   * Kitchen Sink (April Fools' Day RR).
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-eastlake-kitchen-sink-02">draft-eastlake-kitchen-sink-02</a>
   */
  public static final int SINK = 40;

  /**
   * {@link OPTRecord Options - contains EDNS metadata}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3225.html">RFC 3225</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6891.html">RFC 6891</a>
   */
  public static final int OPT = 41;

  /**
   * {@link APLRecord Address Prefix List}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc3123.html">RFC 3123</a>
   */
  public static final int APL = 42;

  /**
   * {@link DSRecord Delegation Signer}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   */
  public static final int DS = 43;

  /**
   * {@link SSHFPRecord SSH Key Fingerprint}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4255.html">RFC 4255</a>
   */
  public static final int SSHFP = 44;

  /**
   * {@link IPSECKEYRecord IPSEC key}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4025.html">RFC 4025</a>
   */
  public static final int IPSECKEY = 45;

  /**
   * {@link RRSIGRecord Resource Record Signature}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   */
  public static final int RRSIG = 46;

  /**
   * {@link NSECRecord Next Secure Name}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc9077.html">RFC 9077</a>
   */
  public static final int NSEC = 47;

  /**
   * {@link DNSKEYRecord DNSSEC Key}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4034.html">RFC 4034</a>
   */
  public static final int DNSKEY = 48;

  /**
   * {@link DHCIDRecord Dynamic Host Configuration Protocol (DHCP) ID}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4701.html">RFC 4701</a>
   */
  public static final int DHCID = 49;

  /**
   * {@link NSEC3Record Next SECure, 3rd edition}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc5155.html">RFC 5155</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc9077.html">RFC 9077</a>
   */
  public static final int NSEC3 = 50;

  /**
   * {@link NSEC3PARAMRecord Next SECure PARAMeter}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc5155.html">RFC 5155</a>
   */
  public static final int NSEC3PARAM = 51;

  /**
   * {@link TLSARecord Transport Layer Security Authentication}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6698.html">RFC 6698</a>
   */
  public static final int TLSA = 52;

  /**
   * {@link SMIMEARecord S/MIME cert association}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8162.html">RFC 8162</a>
   */
  public static final int SMIMEA = 53;

  /**
   * Extensible Delegation Indirection.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-ietf-deleg-13">draft-ietf-deleg-13</a>
   */
  public static final int DELEGPARAM = 54;

  /**
   * {@link HIPRecord Host Identity Protocol (HIP)}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8005.html">RFC 8005</a>
   */
  public static final int HIP = 55;

  /**
   * Zone Status (ZS).
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-reid-dnsext-zs-01">draft-reid-dnsext-zs-01</a>
   */
  public static final int NINFO = 56;

  /**
   * RKEY DNS Resource Record, used for encryption of NAPTR records.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-reid-dnsext-rkey-01">draft-reid-dnsext-rkey-01</a>
   */
  public static final int RKEY = 57;

  /**
   * DNSSEC Trust Anchor History Service.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-wijngaards-dnsop-trust-history-02">draft-wijngaards-dnsop-trust-history-02</a>
   */
  public static final int TALINK = 58;

  /**
   * {@link CDSRecord Child Delegation Signer}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc7344.html">RFC 7344</a>
   */
  public static final int CDS = 59;

  /**
   * {@link CDNSKEYRecord Child DNSKEY}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc7344.html">RFC 7344</a>
   */
  public static final int CDNSKEY = 60;

  /**
   * {@link OPENPGPKEYRecord OpenPGP Key}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc7929.html">RFC 7929</a>
   */
  public static final int OPENPGPKEY = 61;

  /**
   * Child-to-Parent Synchronization.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc7477">RFC 7477</a>
   */
  public static final int CSYNC = 62;

  /**
   * Message Digest for DNS Zones.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8976.html">RFC 8976</a>
   */
  public static final int ZONEMD = 63;

  /**
   * Service Location and Parameter Binding.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9460">RFC 9460</a>
   */
  public static final int SVCB = 64;

  /**
   * HTTPS Service Location and Parameter Binding.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9460">RFC 9460</a>
   */
  public static final int HTTPS = 65;

  /**
   * Endpoint discovery for delegation synchronization.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @since 3.7.2
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9859">RFC 9859</a>
   */
  public static final int DSYNC = 66;

  /**
   * Hierarchical Host Identity Tag.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @since 3.7.2
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9886">RFC 9886</a>
   */
  public static final int HHIT = 67;

  /**
   * UAS Broadcast Remote Identification.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @since 3.7.2
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9886">RFC 9886</a>
   */
  public static final int BRID = 68;

  /**
   * Value coded per a UNECE Recommendation.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-woodcock-faltstrom-external-registry-rrtypes-01">draft-woodcock-faltstrom-external-registry-rrtypes-01</a>
   */
  public static final int UNECE = 69;

  /**
   * Value coded per an ISO standard.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-woodcock-faltstrom-external-registry-rrtypes-01">draft-woodcock-faltstrom-external-registry-rrtypes-01</a>
   */
  public static final int ISO = 70;

  /**
   * {@link SPFRecord Sender Policy Framework}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc7208.html">RFC 7208</a>
   */
  public static final int SPF = 99;

  /**
   * IANA-Reserved.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int UINFO = 100;

  /**
   * IANA-Reserved.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int UID = 101;

  /**
   * IANA-Reserved.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int GID = 102;

  /**
   * IANA-Reserved.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int UNSPEC = 103;

  /**
   * Node Identifier (NID).
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
   */
  public static final int NID = 104;

  /**
   * 32-bit Locator value for ILNPv4-capable node.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
   */
  public static final int L32 = 105;

  /**
   * Unsigned 64-bit Locator value for ILNPv6-capable node.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
   */
  public static final int L64 = 106;

  /**
   * Name of a subnetwork for ILNP.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
   */
  public static final int LP = 107;

  /**
   * EUI-48 Address.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc7043">RFC 7043</a>
   */
  public static final int EUI48 = 108;

  /**
   * EUI-64 Address.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc7043">RFC 7043</a>
   */
  public static final int EUI64 = 109;

  /**
   * NXDOMAIN indicator for Compact Denial of Existence (meta type).
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @since 3.6.5
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9824">RFC 9824</a>
   */
  public static final int NXNAME = 128;

  /**
   * {@link TKEYRecord Transaction key}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc2930.html">RFC 2930</a>
   */
  public static final int TKEY = 249;

  /**
   * {@link TSIGRecord Transaction signature}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8945.html">RFC 8945</a>
   */
  public static final int TSIG = 250;

  /**
   * Incremental zone transfer.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1995.html">RFC 1995</a>
   */
  public static final int IXFR = 251;

  /**
   * Zone transfer.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc5936.html">RFC 5936</a>
   */
  public static final int AXFR = 252;

  /**
   * Transfer mailbox records.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MAILB = 253;

  /**
   * mail agent RRs (obsolete).
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see #MX
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   */
  public static final int MAILA = 254;

  /**
   * Matches any type.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc1035.html">RFC 1035</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc6895.html">RFC 6895</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8482.html">RFC 8482</a>
   */
  public static final int ANY = 255;

  /**
   * {@link URIRecord URI}.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc7553.html">RFC 7553</a>
   */
  public static final int URI = 256;

  /**
   * {@link CAARecord Certification Authority Authorization}.
   *
   * <p>Status: Common (widely deployed).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8659.html">RFC 8659</a>
   */
  public static final int CAA = 257;

  /**
   * Application Visibility and Control.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int AVC = 258;

  /**
   * Digital Object Architecture.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-durand-object-exchange-00">draft-durand-object-exchange-00</a>
   */
  public static final int DOA = 259;

  /**
   * Automatic Multicast Tunneling Relay.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc8777">RFC 8777</a>
   */
  public static final int AMTRELAY = 260;

  /**
   * Resolver Information as Key/Value Pairs.
   *
   * <p>Status: Exotic (specialized or rarely deployed).
   *
   * @since 3.7.2
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc9606">RFC 9606</a>
   */
  public static final int RESINFO = 261;

  /**
   * Public wallet address.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4">IANA
   *     DNS Parameters registry</a>
   */
  public static final int WALLET = 262;

  /**
   * BP Convergence Layer Adapter.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-johnson-dns-ipn-cla-07">draft-johnson-dns-ipn-cla-07</a>
   */
  public static final int CLA = 263;

  /**
   * BP Node Number.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-johnson-dns-ipn-cla-07">draft-johnson-dns-ipn-cla-07</a>
   */
  public static final int IPN = 264;

  /**
   * AI Discovery Association.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-seethiraju-dawn-dan-02">draft-seethiraju-dawn-dan-02</a>
   */
  public static final int AIDISCA = 265;

  /**
   * AI Index.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-seethiraju-dawn-dan-02">draft-seethiraju-dawn-dan-02</a>
   */
  public static final int AIINDEX = 266;

  /**
   * DNSSEC Trust Authorities.
   *
   * <p>Status: Registered (registered with IANA based on a non-RFC specification or external
   * registration).
   */
  public static final int TA = 32768;

  /**
   * {@link DLVRecord DNSSEC Lookaside Validation}.
   *
   * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
   *
   * @see <a href="https://www.rfc-editor.org/rfc/rfc8749.html">RFC 8749</a>
   * @see <a href="https://www.rfc-editor.org/rfc/rfc4431.html">RFC 4431</a>
   */
  public static final int DLV = 32769;

  /**
   * Extensible Delegation.
   *
   * <p>Status: Draft (defined by an Internet-Draft, not an RFC).
   *
   * @since 3.7.2
   * @see <a
   *     href="https://datatracker.ietf.org/doc/html/draft-ietf-deleg-13">draft-ietf-deleg-13</a>
   */
  public static final int DELEG = 61440;

  private static class TypeMnemonic extends Mnemonic {
    private final HashMap<Integer, Supplier<Record>> factories;

    public TypeMnemonic() {
      super("Type", CASE_UPPER);
      setPrefix("TYPE");
      setMaximum(0xFFFF);
      factories = new HashMap<>();
    }

    public void add(int val, String str, Supplier<Record> factory) {
      super.add(val, str);
      factories.put(val, factory);
    }

    public void replace(int val, String str, Supplier<Record> factory) {
      int oldVal = getValue(str);
      if (oldVal != -1) {
        if (oldVal != val) {
          throw new IllegalArgumentException(
              "mnemonic \"" + str + "\" already used by type " + oldVal);
        } else {
          remove(val);
          factories.remove(val);
        }
      }

      add(val, str, factory);
    }

    @Override
    public void check(int val) {
      Type.check(val);
    }

    public Supplier<Record> getFactory(int val) {
      check(val);
      return factories.get(val);
    }
  }

  private static final TypeMnemonic types = new TypeMnemonic();

  static {
    types.add(A, "A", ARecord::new);
    types.add(NS, "NS", NSRecord::new);
    types.add(MD, "MD", MDRecord::new);
    types.add(MF, "MF", MFRecord::new);
    types.add(CNAME, "CNAME", CNAMERecord::new);
    types.add(SOA, "SOA", SOARecord::new);
    types.add(MB, "MB", MBRecord::new);
    types.add(MG, "MG", MGRecord::new);
    types.add(MR, "MR", MRRecord::new);
    types.add(NULL, "NULL", NULLRecord::new);
    types.add(WKS, "WKS", WKSRecord::new);
    types.add(PTR, "PTR", PTRRecord::new);
    types.add(HINFO, "HINFO", HINFORecord::new);
    types.add(MINFO, "MINFO", MINFORecord::new);
    types.add(MX, "MX", MXRecord::new);
    types.add(TXT, "TXT", TXTRecord::new);
    types.add(RP, "RP", RPRecord::new);
    types.add(AFSDB, "AFSDB", AFSDBRecord::new);
    types.add(X25, "X25", X25Record::new);
    types.add(ISDN, "ISDN", ISDNRecord::new);
    types.add(RT, "RT", RTRecord::new);
    types.add(NSAP, "NSAP", NSAPRecord::new);
    types.add(NSAP_PTR, "NSAP-PTR", NSAP_PTRRecord::new);
    types.add(SIG, "SIG", SIGRecord::new);
    types.add(KEY, "KEY", KEYRecord::new);
    types.add(PX, "PX", PXRecord::new);
    types.add(GPOS, "GPOS", GPOSRecord::new);
    types.add(AAAA, "AAAA", AAAARecord::new);
    types.add(LOC, "LOC", LOCRecord::new);
    types.add(NXT, "NXT", NXTRecord::new);
    types.add(EID, "EID");
    types.add(NIMLOC, "NIMLOC");
    types.add(SRV, "SRV", SRVRecord::new);
    types.add(ATMA, "ATMA");
    types.add(NAPTR, "NAPTR", NAPTRRecord::new);
    types.add(KX, "KX", KXRecord::new);
    types.add(CERT, "CERT", CERTRecord::new);
    types.add(A6, "A6", A6Record::new);
    types.add(DNAME, "DNAME", DNAMERecord::new);
    types.add(SINK, "SINK");
    types.add(OPT, "OPT", OPTRecord::new);
    types.add(APL, "APL", APLRecord::new);
    types.add(DS, "DS", DSRecord::new);
    types.add(SSHFP, "SSHFP", SSHFPRecord::new);
    types.add(IPSECKEY, "IPSECKEY", IPSECKEYRecord::new);
    types.add(RRSIG, "RRSIG", RRSIGRecord::new);
    types.add(NSEC, "NSEC", NSECRecord::new);
    types.add(DNSKEY, "DNSKEY", DNSKEYRecord::new);
    types.add(DHCID, "DHCID", DHCIDRecord::new);
    types.add(NSEC3, "NSEC3", NSEC3Record::new);
    types.add(NSEC3PARAM, "NSEC3PARAM", NSEC3PARAMRecord::new);
    types.add(TLSA, "TLSA", TLSARecord::new);
    types.add(SMIMEA, "SMIMEA", SMIMEARecord::new);
    types.add(DELEGPARAM, "DELEGPARAM");

    types.add(HIP, "HIP", HIPRecord::new);
    types.add(NINFO, "NINFO");
    types.add(RKEY, "RKEY");
    types.add(TALINK, "TALINK");
    types.add(CDS, "CDS", CDSRecord::new);
    types.add(CDNSKEY, "CDNSKEY", CDNSKEYRecord::new);
    types.add(OPENPGPKEY, "OPENPGPKEY", OPENPGPKEYRecord::new);
    types.add(CSYNC, "CSYNC", CSYNCRecord::new);
    types.add(ZONEMD, "ZONEMD", ZoneMDRecord::new);
    types.add(SVCB, "SVCB", SVCBRecord::new);
    types.add(HTTPS, "HTTPS", HTTPSRecord::new);
    types.add(DSYNC, "DSYNC", DSYNCRecord::new);
    types.add(HHIT, "HHIT", HHITRecord::new);
    types.add(BRID, "BRID", BRIDRecord::new);
    types.add(UNECE, "UNECE");
    types.add(ISO, "ISO");

    types.add(SPF, "SPF", SPFRecord::new);
    types.add(UINFO, "UINFO");
    types.add(UID, "UID");
    types.add(GID, "GID");
    types.add(UNSPEC, "UNSPEC");
    types.add(NID, "NID", NIDRecord::new);
    types.add(L32, "L32", L32Record::new);
    types.add(L64, "L64", L64Record::new);
    types.add(LP, "LP", LPRecord::new);
    types.add(EUI48, "EUI48", EUI48Record::new);
    types.add(EUI64, "EUI64", EUI64Record::new);
    types.add(NXNAME, "NXNAME");

    types.add(TKEY, "TKEY", TKEYRecord::new);
    types.add(TSIG, "TSIG", TSIGRecord::new);
    types.add(IXFR, "IXFR");
    types.add(AXFR, "AXFR");
    types.add(MAILB, "MAILB");
    types.add(MAILA, "MAILA");
    types.add(ANY, "ANY");
    types.add(URI, "URI", URIRecord::new);
    types.add(CAA, "CAA", CAARecord::new);
    types.add(AVC, "AVC");
    types.add(DOA, "DOA");
    types.add(AMTRELAY, "AMTRELAY", AMTRELAYRecord::new);
    types.add(RESINFO, "RESINFO", RESINFORecord::new);
    types.add(WALLET, "WALLET");
    types.add(CLA, "CLA");
    types.add(IPN, "IPN");
    types.add(AIDISCA, "AIDISCA");
    types.add(AIINDEX, "AIINDEX");

    types.add(TA, "TA");
    types.add(DLV, "DLV", DLVRecord::new);
    types.add(DELEG, "DELEG");
  }

  private Type() {}

  /**
   * Checks that a numeric Type is valid.
   *
   * @throws InvalidTypeException The type is out of range.
   */
  public static void check(int val) {
    if (!Utils.isUInt16(val)) {
      throw new InvalidTypeException(val);
    }
  }

  /**
   * Registers a new record type along with the respective factory. This allows the reimplementation
   * of existing types, the implementation of new types not (yet) supported by the library or the
   * implementation of "private use" record types. Note that the method is not synchronized and its
   * use may interfere with the creation of records in a multi-threaded environment. The method must
   * be used with care in order to avoid unexpected behavior.
   *
   * @param val the numeric representation of the record type.
   * @param str the textual representation of the record type.
   * @param factory the factory; {@code null} may be used if there is no implementation available.
   *     In this case, records of the type will be represented by the {@link UNKRecord} class
   * @since 3.1
   */
  public static void register(int val, String str, Supplier<Record> factory) {
    types.replace(val, str, factory);
  }

  /**
   * Converts a numeric Type into a String.
   *
   * @param val The type value.
   * @return The canonical string representation of the type.
   * @throws InvalidTypeException The type is out of range.
   */
  public static String string(int val) {
    return types.getText(val);
  }

  /**
   * Converts a String representation of a Type into its numeric value.
   *
   * @param s The string representation of the type.
   * @param numberok Whether a number will be accepted or not.
   * @return The type code, or -1 on error.
   */
  public static int value(String s, boolean numberok) {
    int val = types.getValue(s);
    if (val == -1 && numberok) {
      val = types.getValue("TYPE" + s);
    }
    return val;
  }

  /**
   * Converts a String representation of a Type into its numeric value.
   *
   * @return The type code, or -1 on error.
   */
  public static int value(String s) {
    return value(s, false);
  }

  static Supplier<Record> getFactory(int val) {
    return types.getFactory(val);
  }

  /** Is this type valid for a record (a non-meta type)? */
  public static boolean isRR(int type) {
    switch (type) {
      case OPT:
      case TKEY:
      case TSIG:
      case IXFR:
      case AXFR:
      case MAILB:
      case MAILA:
      case ANY:
      case NXNAME:
        return false;
      default:
        return true;
    }
  }
}
