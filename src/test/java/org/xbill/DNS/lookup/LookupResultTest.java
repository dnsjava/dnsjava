// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.lookup;

import static java.util.Collections.singletonList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.net.InetAddress;
import java.util.Collections;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.CNAMERecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.Type;

class LookupResultTest {
  private static final LookupResult PREVIOUS = new LookupResult(false);
  private static final ARecord A_RECORD =
      new ARecord(Name.fromConstantString("a."), DClass.IN, 0, InetAddress.getLoopbackAddress());

  @Test
  void ctor_nullRecords() {
    assertThatExceptionOfType(NullPointerException.class)
        .isThrownBy(
            () -> new LookupResult(PREVIOUS, null, null, false, null, Collections.emptyList()));
  }

  @Test
  void ctor_nullAliases() {
    assertThatExceptionOfType(NullPointerException.class)
        .isThrownBy(
            () -> new LookupResult(PREVIOUS, null, null, false, Collections.emptyList(), null));
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void ctor_authOnly(boolean isAuthenticated) {
    LookupResult lookupResult = new LookupResult(isAuthenticated);
    assertThat(lookupResult.isAuthenticated()).isEqualTo(isAuthenticated);
    assertThat(lookupResult.getAliases()).isEmpty();
    assertThat(lookupResult.getRecords()).isEmpty();
    assertThat(lookupResult.getQueryResponsePairs()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void ctor_singleRecord(boolean isAuthenticated) {
    LookupResult lookupResult = new LookupResult(A_RECORD, isAuthenticated, A_RECORD);
    assertThat(lookupResult.isAuthenticated()).isEqualTo(isAuthenticated);
    assertThat(lookupResult.getAliases()).isEmpty();
    assertThat(lookupResult.getRecords()).hasSize(1);
    assertThat(lookupResult.getQueryResponsePairs()).hasSize(1);
    assertThat(lookupResult.getQueryResponsePairs().get(A_RECORD)).isNull();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void ctor_recordsAliasesAndAuthentication(boolean isAuthenticated) {
    LookupResult lookupResult =
        new LookupResult(singletonList(A_RECORD), Collections.emptyList(), isAuthenticated);

    assertThat(lookupResult.getRecords()).containsExactly(A_RECORD);
    assertThat(lookupResult.getAliases()).isEmpty();
    assertThat(lookupResult.isAuthenticated()).isEqualTo(isAuthenticated);
    assertThat(lookupResult.getQueryResponsePairs()).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void ctor_recordsNoAliasesAndAuthentication(boolean isAuthenticated) {
    LookupResult lookupResult = new LookupResult(singletonList(A_RECORD), null, isAuthenticated);

    assertThat(lookupResult.getRecords()).containsExactly(A_RECORD);
    assertThat(lookupResult.getAliases()).isEmpty();
    assertThat(lookupResult.isAuthenticated()).isEqualTo(isAuthenticated);
    assertThat(lookupResult.getQueryResponsePairs()).isEmpty();
  }

  @Test
  @SuppressWarnings("deprecation")
  void ctor_recordsAliases() {
    LookupResult result = new LookupResult(Collections.emptyList(), Collections.emptyList());
    assertThat(result.getRecords()).isEmpty();
    assertThat(result.getAliases()).isEmpty();
    assertThat(result.isAuthenticated()).isFalse();
  }

  @Test
  @SuppressWarnings("deprecation")
  void ctor_recordsNoAliases() {
    LookupResult result = new LookupResult(Collections.emptyList(), null);
    assertThat(result.getRecords()).isEmpty();
    assertThat(result.getAliases()).isEmpty();
    assertThat(result.isAuthenticated()).isFalse();
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void ctor_copyAliases(boolean authenticated) {
    Record query = Record.newRecord(Name.fromConstantString("query."), Type.A, DClass.IN);
    Record aRecord =
        new ARecord(Name.fromConstantString("c."), DClass.IN, 0, InetAddress.getLoopbackAddress());
    Message response = new Message();
    response.addRecord(query, Section.QUESTION);
    response.addRecord(aRecord, Section.ANSWER);
    LookupResult lookupResult = new LookupResult(query, authenticated, aRecord);

    Name name = Name.fromConstantString("b.");
    LookupResult copy =
        new LookupResult(
            lookupResult, Collections.singletonList(A_RECORD), Collections.singletonList(name));
    assertThat(copy.isAuthenticated()).isEqualTo(authenticated);
    assertThat(copy.getQueryResponsePairs()).isSameAs(lookupResult.getQueryResponsePairs());
    assertThat(copy.getRecords()).containsExactly(A_RECORD);
    assertThat(copy.getAliases()).containsExactly(name);
  }

  @Test
  void getResult() {
    LookupResult lookupResult =
        new LookupResult(
            PREVIOUS, null, null, false, singletonList(A_RECORD), Collections.emptyList());
    assertThat(lookupResult.getRecords()).containsExactly(A_RECORD);
  }

  @Test
  void getAliases() {
    Name name = Name.fromConstantString("b.");
    Record aRecord = new ARecord(name, DClass.IN, 0, InetAddress.getLoopbackAddress());
    LookupResult lookupResult =
        new LookupResult(PREVIOUS, null, null, false, singletonList(aRecord), singletonList(name));
    assertThat(lookupResult.getAliases()).containsExactly(name);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void isAuthenticated(boolean isAuthenticated) {
    LookupResult lookupResult =
        new LookupResult(
            new LookupResult(isAuthenticated),
            null,
            null,
            isAuthenticated,
            singletonList(A_RECORD),
            Collections.emptyList());
    assertThat(lookupResult.isAuthenticated()).isEqualTo(isAuthenticated);
  }

  @ParameterizedTest
  @ValueSource(booleans = {false, true})
  void isAuthenticatedRequiresAllForTrue(boolean isAuthenticated) {
    Name nameA = Name.fromConstantString("a.");
    Name nameB = Name.fromConstantString("b.");
    Record cname = new CNAMERecord(nameA, DClass.IN, 0, nameB);
    Record a = new ARecord(nameB, DClass.IN, 0, InetAddress.getLoopbackAddress());
    LookupResult lookupResult1 = new LookupResult(isAuthenticated);
    LookupResult lookupResult2 =
        new LookupResult(lookupResult1, cname, null, true, singletonList(a), singletonList(nameA));
    assertThat(lookupResult2.isAuthenticated()).isEqualTo(isAuthenticated);
  }
}
