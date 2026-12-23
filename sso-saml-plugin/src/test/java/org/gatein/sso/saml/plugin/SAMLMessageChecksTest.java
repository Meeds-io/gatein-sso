/**
 * This file is part of the Meeds project (https://meeds.io/).
 *
 * Copyright (C) 2026 Meeds Association contact@meeds.io
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 */
package org.gatein.sso.saml.plugin;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.picketlink.common.constants.GeneralConstants;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2LogOutHandler;

import jakarta.servlet.http.HttpServletRequest;
import junit.framework.TestCase;

/**
 * A request that carries a signature parameter is processed only as the query
 * string of a GET request carries its message.
 */
public class SAMLMessageChecksTest extends TestCase {

  private static final String MESSAGE   = "fZJBb4MwDIX/CvIdCISwNmpRO7VpnS6dAu2h20kOwMBbQhIQ";

  private static final String OTHER     = "another+message/with=padding==";

  private static final String SIGNATURE = "c2lnbmF0dXJl%3D";

  private static final String ALGORITHM = "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256";

  private HttpServletRequest  request   = mock(HttpServletRequest.class);

  private final LogCapture    log       = new LogCapture(SAMLMessageChecks.class);

  @Override
  protected void setUp() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY);
    log.start();
  }

  @Override
  protected void tearDown() throws Exception {
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY);
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY);
    log.stop();
  }

  public void testHostNameOfTheAllowedAddressesIsIgnoredAndReportedOnce() {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY,
                       "localhost,idp.example.com,idp.example.com:443,.:1,cafe:8080");
    receiveBackChannelLogoutFrom("127.0.0.1");

    assertTrue(SAMLMessageChecks.isBackChannelLogoutRefused(request));
    assertTrue(SAMLMessageChecks.isBackChannelLogoutRefused(request));

    assertEquals(List.of(ignoredEntryWarning("localhost"),
                         ignoredEntryWarning("idp.example.com"),
                         ignoredEntryWarning("idp.example.com:443"),
                         ignoredEntryWarning(".:1"),
                         ignoredEntryWarning("cafe:8080")),
                 log.warnings());
  }

  public void testAllowedEntryStartingWithADotIsNotReadAsAnAddress() {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, ".:2");
    receiveBackChannelLogoutFrom("127.0.0.1");

    assertTrue(SAMLMessageChecks.isBackChannelLogoutRefused(request));

    assertEquals(List.of(ignoredEntryWarning(".:2")), log.warnings());
    // A text that reaches the JDK parsing and is refused by it is logged at debug level
    assertEquals(List.of(), log.debugs());
  }

  public void testAllowedAddressesAreTrimmedAndEmptyEntriesSkipped() {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, " ,192.0.2.1 , 192.0.2.10 ,");
    receiveBackChannelLogoutFrom("192.0.2.10");

    assertFalse(SAMLMessageChecks.isBackChannelLogoutRefused(request));
    assertEquals(List.of(), log.warnings());
  }

  public void testBracketedIPv6AndIPv4EntriesAreRead() {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "[2001:db8::1],192.0.2.10");

    receiveBackChannelLogoutFrom("2001:db8:0:0:0:0:0:1");
    assertFalse(SAMLMessageChecks.isBackChannelLogoutRefused(request));
    receiveBackChannelLogoutFrom("192.0.2.10");
    assertFalse(SAMLMessageChecks.isBackChannelLogoutRefused(request));
  }

  public void testRequestWithoutRemoteAddressIsRefused() {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "192.0.2.10");
    receiveBackChannelLogoutFrom(null);

    assertTrue(SAMLMessageChecks.isBackChannelLogoutRefused(request));
  }

  public void testSignatureWithoutAMessageInTheQueryStringIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_RESPONSE_KEY, MESSAGE);
    receive("GET",
            SamlResponseFixture.queryParameter(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY, SIGNATURE),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testRequestWithoutSignatureIsNotRefused() {
    Map<String, String[]> parameters = new HashMap<>();
    parameters.put(GeneralConstants.SAML_REQUEST_KEY, new String[] { MESSAGE });
    SamlResponseFixture.receive(request, "POST", null, parameters);

    assertFalse(SAMLMessageChecks.isSignedRedirectMessageRefused(request));
  }

  public void testRequestWithoutParametersIsNotRefused() {
    assertFalse(SAMLMessageChecks.isSignedRedirectMessageRefused(request));
  }

  public void testSignedRequestInTheQueryStringIsNotRefused() {
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertFalse(SAMLMessageChecks.isSignedRedirectMessageRefused(request));
  }

  public void testSignedResponseInTheQueryStringIsNotRefused() {
    receive("GET", query(GeneralConstants.SAML_RESPONSE_KEY, MESSAGE), parameters(GeneralConstants.SAML_RESPONSE_KEY, MESSAGE));

    assertFalse(SAMLMessageChecks.isSignedRedirectMessageRefused(request));
  }

  public void testSignedMessageWithARelayStateIsNotRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { OTHER });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, OTHER),
            parameters);

    assertFalse(isRefused(request));
  }

  public void testDuplicatedRelayStateIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { OTHER, MESSAGE });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, OTHER) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, MESSAGE),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testRelayStateDuplicatedInTheQueryStringIsRefusedWhateverTheServletReports() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { OTHER });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, OTHER) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, MESSAGE),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testRelayStateOfTheServletThatDiffersFromTheQueryStringIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { MESSAGE });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, OTHER),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testRelayStateOfTheBodyAlongsideAQueryStringWithoutOneIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { OTHER });
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters);

    assertTrue(isRefused(request));
  }

  public void testRelayStateOfTheQueryStringMissingFromTheServletIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, OTHER),
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testSignedMessageWithoutSignatureAlgorithmIsNotRefused() {
    receive("GET",
            SamlResponseFixture.queryParameter(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&Signature=" + SIGNATURE,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertFalse(isRefused(request));
  }

  public void testValueOfTheServletIsTheDecodedValueOfTheQueryString() {
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, OTHER), parameters(GeneralConstants.SAML_REQUEST_KEY, OTHER));

    assertFalse(isRefused(request));
  }

  public void testSignedMessageSentByPostIsRefused() {
    receive("POST", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testSignedMessageOfAnotherMethodIsRefused() {
    receive("HEAD", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testSignedMessageWithoutQueryStringIsRefused() {
    receive("GET", null, parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testMessageOfTheBodyAlongsideTheSignatureOfTheQueryStringIsRefused() {
    receive("GET",
            "SigAlg=" + ALGORITHM + "&Signature=" + SIGNATURE,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testQueryStringWithBothMessagesIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.SAML_RESPONSE_KEY, new String[] { MESSAGE });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.SAML_RESPONSE_KEY, MESSAGE),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testOtherMessageOfTheBodyIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.SAML_RESPONSE_KEY, new String[] { OTHER });
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters);

    assertTrue(isRefused(request));
  }

  public void testDuplicatedMessageIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.SAML_REQUEST_KEY, new String[] { MESSAGE, OTHER });
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&"
                  + SamlResponseFixture.queryParameter(GeneralConstants.SAML_REQUEST_KEY, OTHER),
            parameters);

    assertTrue(isRefused(request));
  }

  public void testMessageOfTheBodyAlongsideTheMessageOfTheQueryStringIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.SAML_REQUEST_KEY, new String[] { MESSAGE, OTHER });
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters);

    assertTrue(isRefused(request));
  }

  public void testDuplicatedSignatureIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&Signature=" + SIGNATURE,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testDuplicatedSignatureAlgorithmIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&SigAlg=" + ALGORITHM,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testSignatureOfTheBodyAlongsideTheQueryStringIsRefused() {
    receive("GET",
            SamlResponseFixture.queryParameter(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&SigAlg=" + ALGORITHM,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testValueOfTheServletThatDiffersFromTheQueryStringIsRefused() {
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters(GeneralConstants.SAML_REQUEST_KEY, OTHER));

    assertTrue(isRefused(request));
  }

  public void testMessageWithoutValueInTheServletIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.SAML_REQUEST_KEY, new String[0]);
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters);

    assertTrue(isRefused(request));
  }

  public void testLookAlikeNameAlongsideTheExactNamesIsRefused() {
    for (String name : new String[] { "SAMLRequest", "SAMLResponse", "SigAlg", "Signature", "RelayState" }) {
      receive("GET",
              query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&X" + name + "=a",
              parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

      assertTrue(name, isRefused(request));
    }
  }

  public void testLookAlikeNameOfTheMessageIsRefused() {
    receive("GET", "X" + query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE), parameters(GeneralConstants.SAML_REQUEST_KEY, OTHER));

    assertTrue(isRefused(request));
  }

  public void testExactNameInsideAValueIsRefused() {
    Map<String, String[]> parameters = parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE);
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { "xSigAlg=y" });
    receive("GET", query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&RelayState=xSigAlg=y", parameters);

    assertTrue(isRefused(request));
  }

  public void testEncodedNameAlongsideTheExactNameIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&Sig%41lg=" + ALGORITHM,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testEncodedNameIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE).replace("Signature=", "Signat%75re="),
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testNameWithoutValueIsRefused() {
    receive("GET",
            query(GeneralConstants.SAML_REQUEST_KEY, MESSAGE) + "&SigAlg",
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  public void testQueryStringThatCannotBeDecodedIsRefused() {
    receive("GET",
            "SAMLRequest=%zz&SigAlg=" + ALGORITHM + "&Signature=" + SIGNATURE,
            parameters(GeneralConstants.SAML_REQUEST_KEY, MESSAGE));

    assertTrue(isRefused(request));
  }

  private static boolean isRefused(HttpServletRequest request) {
    return SAMLMessageChecks.isSignedRedirectMessageRefused(request);
  }

  private void receive(String method, String queryString, Map<String, String[]> parameters) {
    SamlResponseFixture.receive(request, method, queryString, parameters);
  }

  private static Map<String, String[]> parameters(String messageName, String message) {
    return SamlResponseFixture.redirectParameters(messageName, message);
  }

  private static String query(String messageName, String message) {
    return SamlResponseFixture.queryParameter(messageName, message) + "&SigAlg=" + ALGORITHM + "&Signature=" + SIGNATURE;
  }

  private static String ignoredEntryWarning(String entry) {
    return "The entry '" + entry + "' of gatein.sso.saml.backchannel.logout.allowed.addresses is ignored: "
        + "it is not an IP address.";
  }

  private void receiveBackChannelLogoutFrom(String remoteAddress) {
    when(request.getParameter(SAML2LogOutHandler.BACK_CHANNEL_LOGOUT)).thenReturn("true");
    when(request.getRemoteAddr()).thenReturn(remoteAddress);
  }

}
