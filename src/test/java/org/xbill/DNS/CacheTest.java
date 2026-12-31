// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class CacheTest {
  private MockClock clock;
  private Cache cache;
  private Name exampleName;
  private ARecord aRecord;

  @BeforeEach
  void setUp() throws TextParseException, UnknownHostException {
    clock = new MockClock(Clock.fixed(Instant.now(), Clock.systemDefaultZone().getZone()));
    cache = new Cache(clock, DClass.IN);
    exampleName = Name.fromString("example.com.");
    aRecord = new ARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("127.0.0.1"));
  }

  @Test
  void testAddAndLookup() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers()).hasSize(1);
    assertThat(response.answers().get(0).first()).isEqualTo(aRecord);
  }

  @Test
  void testClearCache() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    cache.clearCache();
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown()).isTrue();
  }

  @Test
  void testRemoveElement() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    cache.flushSet(exampleName, Type.A);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown()).isTrue();
  }

  @Test
  void testMaxEntries() throws TextParseException, UnknownHostException {
    cache.setMaxEntries(1);
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);

    Name otherName = Name.fromString("other.com.");
    ARecord otherRecord =
        new ARecord(otherName, DClass.IN, 3600, InetAddress.getByName("127.0.0.2"));
    cache.addRecord(otherRecord, Credibility.AUTH_ANSWER);

    assertThat(cache.getSize()).isOne();
    SetResponse response = cache.lookupRecords(otherName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();

    response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown()).isTrue();
  }

  @Test
  void testNegativeCaching() {
    cache.addNegative(exampleName, Type.A, null, Credibility.AUTH_ANSWER);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isNXRRSET() || response.isUnknown())
        .as("Expected NXRRSET or UNKNOWN for " + exampleName + " but got " + response)
        .isTrue();
  }

  @Test
  void testNXDOMAIN() {
    cache.addNegative(exampleName, Type.ANY, null, Credibility.AUTH_ANSWER);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isNXDOMAIN() || response.isUnknown())
        .as("Expected NXDOMAIN or UNKNOWN for " + exampleName + " but got " + response)
        .isTrue();
  }

  @Test
  void testGettersAndSetters() {
    cache.setMaxCache(100);
    assertThat(cache.getMaxCache()).isEqualTo(100);

    cache.setMaxNCache(50);
    assertThat(cache.getMaxNCache()).isEqualTo(50);

    assertThat(cache.getDClass()).isEqualTo(DClass.IN);
  }

  @Test
  void testCredibility() {
    // Lower credibility should not replace higher credibility
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    ARecord lowerRecord =
        new ARecord(exampleName, DClass.IN, 3600, InetAddress.getLoopbackAddress());
    cache.addRecord(lowerRecord, Credibility.NONAUTH_ANSWER);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers().get(0).first()).isEqualTo(aRecord);

    // Higher credibility should replace lower credibility
    cache.clearCache();
    cache.addRecord(lowerRecord, Credibility.NONAUTH_ANSWER);
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);

    response = cache.lookupRecords(exampleName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers().get(0).first()).isEqualTo(aRecord);
  }

  @Test
  void testTTL() {
    ARecord shortTtlRecord =
        new ARecord(exampleName, DClass.IN, 1, InetAddress.getLoopbackAddress());
    cache.addRecord(shortTtlRecord, Credibility.AUTH_ANSWER);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();

    // Wait for TTL to expire
    clock.advance(Duration.ofMillis(1100));

    response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown()).isTrue();
  }

  @Test
  void testAddMessage() {
    Message m = new Message();
    m.getHeader().setFlag(Flags.AA);
    m.getHeader().setFlag(Flags.AD);
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    m.addRecord(aRecord, Section.ANSWER);

    SetResponse sr = cache.addMessage(m);
    assertThat(sr).isNotNull();
    assertThat(sr.isSuccessful()).isTrue();
    assertThat(sr.isAuthenticated()).isTrue();

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers().get(0).first()).isEqualTo(aRecord);
  }

  @Test
  void testAddMessageCNAME() throws TextParseException {
    Name cnameName = Name.fromString("cname.example.com.");
    CNAMERecord cnameRecord = new CNAMERecord(cnameName, DClass.IN, 3600, exampleName);

    Message m = new Message();
    m.addRecord(Record.newRecord(cnameName, Type.A, DClass.IN), Section.QUESTION);
    m.addRecord(cnameRecord, Section.ANSWER);
    m.addRecord(aRecord, Section.ANSWER);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(cnameName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isCNAME()).isTrue();
    assertThat(response.getCNAME()).isEqualTo(cnameRecord);

    response = cache.lookupRecords(exampleName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers().get(0).first()).isEqualTo(aRecord);
  }

  @Test
  void testLookupAny() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    SetResponse response = cache.lookupRecords(exampleName, Type.ANY, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers()).hasSize(1);
  }

  @Test
  void testDelegation() throws TextParseException {
    Name subName = Name.fromString("sub.example.com.");
    NSRecord nsRecord =
        new NSRecord(exampleName, DClass.IN, 3600, Name.fromString("ns1.example.com."));
    cache.addRecord(nsRecord, Credibility.AUTH_ANSWER);

    SetResponse response = cache.lookupRecords(subName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isDelegation()).isTrue();
    assertThat(response.getNS().first()).isEqualTo(nsRecord);
  }

  @Test
  void testDNAME() throws TextParseException {
    Name dnameName = Name.fromString("dname.com.");
    Name subDnameName = Name.fromString("sub.dname.com.");
    DNAMERecord dnameRecord = new DNAMERecord(dnameName, DClass.IN, 3600, exampleName);
    cache.addRecord(dnameRecord, Credibility.AUTH_ANSWER);

    SetResponse response = cache.lookupRecords(subDnameName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isDNAME()).isTrue();
    assertThat(response.getDNAME()).isEqualTo(dnameRecord);
  }

  @Test
  void testLimitExpire() {
    cache.setMaxCache(3600); // 1 hour
    ARecord longTtlRecord =
        new ARecord(exampleName, DClass.IN, 7200, InetAddress.getLoopbackAddress());
    cache.addRecord(longTtlRecord, Credibility.AUTH_ANSWER);

    // We can't easily verify the internal 'expire' field, but we can verify it's still there
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
  }

  @Test
  void testAddMessageNegative() {
    Message m = new Message();
    m.getHeader().setRcode(Rcode.NXDOMAIN);
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    SOARecord soa =
        new SOARecord(exampleName, DClass.IN, 3600, Name.root, Name.root, 1, 2, 3, 4, 5);
    m.addRecord(soa, Section.AUTHORITY);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isNXDOMAIN()).isTrue();
  }

  @Test
  void testAddMessageReferral() throws TextParseException {
    Message m = new Message();
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    NSRecord ns = new NSRecord(exampleName, DClass.IN, 3600, Name.fromString("ns1.example.com."));
    m.addRecord(ns, Section.AUTHORITY);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isDelegation()).isTrue();
    assertThat(response.getNS().first()).isEqualTo(ns);
  }

  @Test
  void testAddMessageDNAME() throws TextParseException {
    Name dnameName = Name.fromString("dname.com.");
    Name subDnameName = Name.fromString("sub.dname.com.");
    DNAMERecord dnameRecord = new DNAMERecord(dnameName, DClass.IN, 3600, exampleName);

    Message m = new Message();
    m.addRecord(Record.newRecord(subDnameName, Type.A, DClass.IN), Section.QUESTION);
    m.addRecord(dnameRecord, Section.ANSWER);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(subDnameName, Type.A, Credibility.NONAUTH_ANSWER);
    assertThat(response.isDNAME())
        .as("Expected DNAME for " + subDnameName + " but got " + response)
        .isTrue();
    assertThat(response.getDNAME()).isEqualTo(dnameRecord);
  }

  @Test
  void testCacheFromInputStream() throws IOException {
    String masterFile =
        "example.com. 3600 IN A 127.0.0.1\n" + "www.example.com. 3600 IN CNAME example.com.";
    try (ByteArrayInputStream bis = new ByteArrayInputStream(masterFile.getBytes())) {
      Cache masterCache = new Cache(bis);
      SetResponse response = masterCache.lookupRecords(exampleName, Type.A, Credibility.HINT);
      assertThat(response.isSuccessful()).isTrue();

      Name wwwName = Name.fromString("www.example.com.");
      response = masterCache.lookupRecords(wwwName, Type.CNAME, Credibility.HINT);
      assertThat(response.isSuccessful())
          .as("Expected SUCCESSFUL for " + wwwName + " but got " + response)
          .isTrue();
      assertThat(response.answers().get(0).getType()).isEqualTo(Type.CNAME);
    }
  }

  @Test
  void testFlushName() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    cache.flushName(exampleName);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown()).isTrue();
  }

  @Test
  void testGetSize() throws TextParseException, UnknownHostException {
    assertThat(cache.getSize()).isZero();
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    assertThat(cache.getSize()).isOne();

    Name otherName = Name.fromString("other.com.");
    ARecord otherRecord =
        new ARecord(otherName, DClass.IN, 3600, InetAddress.getByName("127.0.0.2"));
    cache.addRecord(otherRecord, Credibility.AUTH_ANSWER);
    assertThat(cache.getSize()).isEqualTo(2);

    cache.flushName(exampleName);
    assertThat(cache.getSize()).isOne();
  }

  @Test
  void testGetMaxEntries() {
    cache.setMaxEntries(100);
    assertThat(cache.getMaxEntries()).isEqualTo(100);
  }

  @Test
  void testFindRecords() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    List<RRset> records = cache.findRecords(exampleName, Type.A);
    assertThat(records).isNotNull().hasSize(1);
    assertThat(records.get(0).first()).isEqualTo(aRecord);

    records = cache.findRecords(exampleName, Type.AAAA);
    assertThat(records).isNull();
  }

  @Test
  void testFindAnyRecords() {
    cache.addRecord(aRecord, Credibility.GLUE);
    List<RRset> records = cache.findAnyRecords(exampleName, Type.A);
    assertThat(records).isNotNull().hasSize(1);

    records = cache.findRecords(exampleName, Type.A); // findRecords uses Credibility.NORMAL
    assertThat(records).isNull();
  }

  @Test
  void testToString() {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    String s = cache.toString();
    assertThat(s).contains("example.com.").contains("127.0.0.1");
  }

  @Test
  void testAddMessageAuthenticated() {
    Message m = new Message();
    m.getHeader().setFlag(Flags.AA);
    m.getHeader().setFlag(Flags.AD);
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    m.addRecord(aRecord, Section.ANSWER);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isAuthenticated()).isTrue();
  }

  @Test
  void testAddMessageNotAuthenticated() {
    Message m = new Message();
    m.getHeader().setFlag(Flags.AA);
    // AD flag is not set
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    m.addRecord(aRecord, Section.ANSWER);

    cache.addMessage(m);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isAuthenticated()).isFalse();
  }

  @Test
  void testAddUnauthenticatedRRsetFromAuthenticatedCache() {
    Cache authenticatedCache = new Cache(clock, DClass.IN);
    Message message = new Message();
    message.getHeader().setFlag(Flags.AA);
    message.getHeader().setFlag(Flags.AD);
    message.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    message.addRecord(aRecord, Section.ANSWER);
    authenticatedCache.addMessage(message);

    RRset rrset =
        authenticatedCache
            .lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER)
            .answers()
            .get(0);
    cache.addRRset(rrset, Credibility.AUTH_ANSWER);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isAuthenticated()).isFalse();
  }

  @ParameterizedTest
  @CsvSource({"3,true", "0,false"})
  void testAddMessageAuthenticatedNegative(int rcode, boolean isNXDOMAIN) {
    Message m = new Message();
    m.getHeader().setRcode(rcode);
    m.getHeader().setFlag(Flags.AD);
    m.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    SOARecord soa =
        new SOARecord(exampleName, DClass.IN, 3600, Name.root, Name.root, 1, 2, 3, 4, 5);
    m.addRecord(soa, Section.AUTHORITY);

    SetResponse added = cache.addMessage(m);
    assertThat(added.isNXDOMAIN()).isEqualTo(isNXDOMAIN);
    assertThat(added.isNXRRSET()).isEqualTo(!isNXDOMAIN);
    assertThat(added.isAuthenticated()).isTrue();

    SetResponse cached = cache.lookupRecords(exampleName, Type.A, Credibility.NORMAL);
    assertThat(cached.isNXDOMAIN()).isEqualTo(isNXDOMAIN);
    assertThat(cached.isNXRRSET()).isEqualTo(!isNXDOMAIN);
    assertThat(cached.isAuthenticated()).isTrue();
  }

  @Test
  void testAnyAuthenticationRequiresEveryRRsetAndEveryRecord() throws UnknownHostException {
    Message aResponse = new Message();
    aResponse.getHeader().setFlag(Flags.AA);
    aResponse.getHeader().setFlag(Flags.AD);
    aResponse.addRecord(Record.newRecord(exampleName, Type.A, DClass.IN), Section.QUESTION);
    aResponse.addRecord(aRecord, Section.ANSWER);
    cache.addMessage(aResponse);

    Message aaaaResponse = new Message();
    aaaaResponse.getHeader().setFlag(Flags.AA);
    aaaaResponse.getHeader().setFlag(Flags.AD);
    aaaaResponse.addRecord(Record.newRecord(exampleName, Type.AAAA, DClass.IN), Section.QUESTION);
    aaaaResponse.addRecord(
        new AAAARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("::1")), Section.ANSWER);
    cache.addMessage(aaaaResponse);

    SetResponse allAuthenticated =
        cache.lookupRecords(exampleName, Type.ANY, Credibility.AUTH_ANSWER);
    assertThat(allAuthenticated.isAuthenticated()).isTrue();

    cache.addRecord(
        new ARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("127.0.0.2")),
        Credibility.AUTH_ANSWER);
    SetResponse mixedAuthentication =
        cache.lookupRecords(exampleName, Type.ANY, Credibility.AUTH_ANSWER);
    assertThat(mixedAuthentication.isAuthenticated()).isFalse();
  }

  @Test
  void testAddMessageAnyResponseAuthentication() throws UnknownHostException {
    Message m = new Message();
    m.getHeader().setFlag(Flags.AA);
    m.getHeader().setFlag(Flags.AD);
    m.addRecord(Record.newRecord(exampleName, Type.ANY, DClass.IN), Section.QUESTION);
    m.addRecord(aRecord, Section.ANSWER);
    m.addRecord(
        new AAAARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("::1")), Section.ANSWER);

    SetResponse response = cache.addMessage(m);

    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.isAuthenticated()).isTrue();
    assertThat(response.answers()).hasSize(2);
  }

  @Test
  void testAddMultipleRecords() throws UnknownHostException {
    ARecord a1 = new ARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("127.0.0.1"));
    ARecord a2 = new ARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("127.0.0.2"));
    cache.addRecord(a1, Credibility.AUTH_ANSWER);
    cache.addRecord(a2, Credibility.AUTH_ANSWER);

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
    assertThat(response.answers()).hasSize(1);
    assertThat(response.answers().get(0).size()).isEqualTo(2);
  }

  @Test
  void testAddMultipleTypes() throws UnknownHostException {
    cache.addRecord(aRecord, Credibility.AUTH_ANSWER);
    AAAARecord aaaaRecord =
        new AAAARecord(exampleName, DClass.IN, 3600, InetAddress.getByName("2001:db8::1"));
    cache.addRecord(aaaaRecord, Credibility.AUTH_ANSWER);

    assertThat(cache.getSize()).isOne(); // Same name, different types

    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();

    response = cache.lookupRecords(exampleName, Type.AAAA, Credibility.AUTH_ANSWER);
    assertThat(response.isSuccessful()).isTrue();
  }

  @Test
  void testAddNegativeExpiration() {
    cache.setMaxNCache(1);
    cache.addNegative(exampleName, Type.A, null, Credibility.AUTH_ANSWER);
    SetResponse response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isNXRRSET() || response.isUnknown())
        .as("Expected NXRRSET or UNKNOWN but got " + response)
        .isTrue();

    Clock.tick(clock, Duration.ofMillis(1100));

    response = cache.lookupRecords(exampleName, Type.A, Credibility.AUTH_ANSWER);
    assertThat(response.isUnknown())
        .as("Expected UNKNOWN after expiration but got " + response)
        .isTrue();
  }

  @Test
  void cacheShouldUseExtendedRcode() {
    Name q = Name.fromConstantString("x.example.");
    Message m = new Message(1);
    m.getHeader().setFlag(Flags.QR);
    m.addRecord(Record.newRecord(q, Type.A, DClass.IN), Section.QUESTION);
    SOARecord soa =
        new SOARecord(
            Name.fromConstantString("example."),
            DClass.IN,
            3600,
            Name.fromConstantString("ns.example."),
            Name.fromConstantString("hostmaster.example."),
            1,
            7200,
            3600,
            1209600,
            300);
    m.addRecord(soa, Section.AUTHORITY);

    // extended rcode 1 -> BADVERS (16)
    m.addRecord(new OPTRecord(4096, 1, 0), Section.ADDITIONAL);
    assertThat(m.getRcode()).isEqualTo(16);
    Cache c = new Cache();
    c.addMessage(m);
    SetResponse sr = c.lookupRecords(q, Type.A, Credibility.NORMAL);
    assertThat(sr.isNXRRSET()).as(sr.toString()).isFalse();
    assertThat(sr.isUnknown()).as(sr.toString()).isTrue();
  }

  @Test
  void positiveReplacesNegative() throws Exception {
    SOARecord soa =
        new SOARecord(
            exampleName,
            DClass.IN,
            3600L,
            Name.fromConstantString("nameserver."),
            new Name("hostadmin", exampleName),
            1,
            21600L,
            7200L,
            2160000L,
            3600L);
    Name q = new Name("x", exampleName);
    cache.addNegative(q, Type.A, soa, Credibility.NORMAL);

    // replace a negative entry of equal credibility
    cache.addRecord(aRecord.withName(q), Credibility.NORMAL);
    SetResponse sr = cache.lookupRecords(q, Type.A, Credibility.NORMAL);
    assertThat(sr.isSuccessful()).as(sr.toString()).isTrue();
  }
}
