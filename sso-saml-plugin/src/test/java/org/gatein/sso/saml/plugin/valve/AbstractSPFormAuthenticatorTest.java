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
package org.gatein.sso.saml.plugin.valve;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

import org.apache.catalina.Context;
import org.apache.catalina.Session;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.log4j.AppenderSkeleton;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.picketlink.common.PicketLinkLogger;
import org.picketlink.common.constants.GeneralConstants;

import jakarta.servlet.http.HttpServletResponse;
import junit.framework.TestCase;

public class AbstractSPFormAuthenticatorTest extends TestCase {

  private Request  request;

  private Response response;

  private Session  session;

  private final ErrorAppender errors = new ErrorAppender();

  @Override
  protected void setUp() throws Exception {
    Logger.getLogger(PicketLinkLogger.class.getPackage().getName()).addAppender(errors);
    request = mock(Request.class);
    response = mock(Response.class);
    session = mock(Session.class);
    Context context = mock(Context.class);
    when(request.getContext()).thenReturn(context);
    when(context.getLoginConfig()).thenReturn(new LoginConfig());
    when(request.getSessionInternal(true)).thenReturn(session);
  }

  @Override
  protected void tearDown() throws Exception {
    Logger.getLogger(PicketLinkLogger.class.getPackage().getName()).removeAppender(errors);
  }

  public void testRestoredRequestKeepsConstraintsRefresh() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED_CONSTRAINTS_NEED_REFRESH");

    assertEquals("PASSED_CONSTRAINTS_NEED_REFRESH", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.registered);
    verify(response, never()).sendError(HttpServletResponse.SC_BAD_REQUEST);
    assertTrue(authenticator.authenticate(request, response));
  }

  public void testRestoredRequestPassed() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");

    assertEquals("PASSED", authenticator.authenticateExtended(request, response));
    verify(response, never()).sendError(HttpServletResponse.SC_BAD_REQUEST);
  }

  public void testRestoreFailureSendsBadRequest() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("FAILED");

    assertEquals("FAILED", authenticator.authenticateExtended(request, response));
    verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST);
    assertFalse(authenticator.authenticate(request, response));
  }

  public void testSaml11ResponseRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(saml11Response());

    assertRefused(authenticator);
    assertFalse(authenticator.authenticate(request, response));
  }

  public void testSaml11ResponseWithoutMinorVersionRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml11Xml("MajorVersion=\"1\"")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseWithVersionAttributeRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml11Xml("Version=\"1.1\"")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseWithUnparsableVersionRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml11Xml("MajorVersion=\"x\" MinorVersion=\"y\"")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseWithoutAnyVersionRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml11Xml("")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseInPostBindingRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(plain(saml11Xml("MajorVersion=\"1\" MinorVersion=\"1\"")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseInPostBindingWithoutMinorVersionRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(plain(saml11Xml("MajorVersion=\"1\"")));

    assertRefused(authenticator);
  }

  public void testSaml11ResponseRefusedWhenAlreadyAuthenticated() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    Principal principal = mock(Principal.class);
    when(request.getUserPrincipal()).thenReturn(principal);
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(saml11Response());

    assertRefused(authenticator);
  }

  public void testUnreadableResponseRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn("not a saml response");

    assertRefused(authenticator);
    assertParsingErrorLogged();
  }

  public void testResponseWithCharacterOutsideBase64AlphabetRefusedAndLogged() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn("###");

    assertRefused(authenticator);
    assertParsingErrorLogged();
  }

  public void testResponseWithCharacterOutsideBase64AlphabetInPostBindingRefusedAndLogged() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn("###");

    assertRefused(authenticator);
    assertParsingErrorLogged();
  }

  public void testNotXmlResponseRefused() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(plain("not xml at all"));

    assertRefused(authenticator);
    assertParsingErrorLogged();
  }

  public void testSaml2ResponseReachesSaml2Handling() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("FAILED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml2Xml()));

    assertEquals("PASSED", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.saml2Handled);
    assertFalse(authenticator.saml2PostBinding);
    verify(response, never()).sendError(HttpServletResponse.SC_FORBIDDEN);
  }

  public void testSaml2ResponseInPostBindingReachesSaml2Handling() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("FAILED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(plain(saml2Xml()));

    assertEquals("PASSED", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.saml2Handled);
    assertTrue(authenticator.saml2PostBinding);
    verify(response, never()).sendError(HttpServletResponse.SC_FORBIDDEN);
  }

  public void testMethodSpelledInLowerCaseIsNotThePostBinding() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("FAILED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("post");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml2Xml()));

    assertEquals("PASSED", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.saml2Handled);
    assertFalse(authenticator.saml2PostBinding);
    verify(response, never()).sendError(HttpServletResponse.SC_FORBIDDEN);
  }

  public void testResponseOfPostBindingRefusedWhenMethodIsSpelledInLowerCase() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getMethod()).thenReturn("post");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(plain(saml2Xml()));

    assertRefused(authenticator);
  }

  public void testSaml2ResponseNotAuthenticatedByItsHandlingFails() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    authenticator.saml2Authenticates = false;
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(deflated(saml2Xml()));

    assertEquals("FAILED", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.saml2Handled);
    verify(response, never()).sendError(HttpServletResponse.SC_FORBIDDEN);
  }

  public void testAlreadyAuthenticatedRequestPassed() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("FAILED");
    authenticator.matches = false;
    when(request.getUserPrincipal()).thenReturn(mock(Principal.class));

    assertEquals("PASSED", authenticator.authenticateExtended(request, response));
    assertFalse(authenticator.registered);
  }

  public void testLocalLogoutFailed() throws Exception {
    RestoringAuthenticator authenticator = new RestoringAuthenticator("PASSED");
    authenticator.matches = false;
    when(request.getParameter(GeneralConstants.LOCAL_LOGOUT)).thenReturn("true");

    assertEquals("FAILED", authenticator.authenticateExtended(request, response));
    assertTrue(authenticator.loggedOut);
    assertFalse(authenticator.authenticate(request, response));
  }

  private void assertRefused(RestoringAuthenticator authenticator) throws IOException {
    assertEquals("FAILED", authenticator.authenticateExtended(request, response));
    verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
    verify(request, never()).setUserPrincipal(any());
    verify(session, never()).setNote(anyString(), any());
    assertFalse(authenticator.registered);
    assertFalse(authenticator.restored);
    assertFalse(authenticator.saml2Handled);
  }

  private void assertParsingErrorLogged() {
    assertEquals(1, errors.messages.size());
    assertTrue(errors.messages.get(0), errors.messages.get(0).contains("Error parsing the response from the IDP"));
  }

  private static String saml11Response() throws IOException {
    return deflated(saml11Xml("MajorVersion=\"1\" MinorVersion=\"1\""));
  }

  private static String saml11Xml(String responseVersion) {
    return "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:protocol\" "
        + "ResponseID=\"_response1\" " + responseVersion + " IssueInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:1.0:assertion\" AssertionID=\"_assertion1\" "
        + "MajorVersion=\"1\" MinorVersion=\"1\" Issuer=\"idp\" IssueInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:AuthenticationStatement AuthenticationMethod=\"urn:oasis:names:tc:SAML:1.0:am:password\" "
        + "AuthenticationInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:Subject><saml:NameIdentifier>john</saml:NameIdentifier></saml:Subject>"
        + "</saml:AuthenticationStatement>"
        + "</saml:Assertion></samlp:Response>";
  }

  private static String saml2Xml() {
    return "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
        + "ID=\"_response2\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">idp</saml:Issuer>"
        + "</samlp:Response>";
  }

  private static String plain(String xml) {
    return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
  }

  private static String deflated(String xml) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (DeflaterOutputStream deflater = new DeflaterOutputStream(bytes, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
      deflater.write(xml.getBytes(StandardCharsets.UTF_8));
    }
    return Base64.getEncoder().encodeToString(bytes.toByteArray());
  }

  /**
   * A service provider valve whose request matches the one saved before the
   * IDP round trip, and whose restore outcome is fixed by the test.
   */
  private static class RestoringAuthenticator extends ServiceProviderAuthenticator {

    private final AuthenticationResult restoreResult;

    private boolean                    registered;

    private boolean                    matches            = true;

    private boolean                    loggedOut;

    private boolean                    restored;

    private boolean                    saml2Handled;

    private boolean                    saml2PostBinding;

    private boolean                    saml2Authenticates = true;

    RestoringAuthenticator(String restoreResult) {
      this.restoreResult = AuthenticationResult.valueOf(restoreResult);
    }

    String authenticateExtended(Request request, HttpServletResponse response) throws IOException {
      return doAuthenticateExtended(request, response).name();
    }

    @Override
    protected boolean matchRequest(Request request) {
      return matches;
    }

    @Override
    protected void sendToLogoutPage(Request request, Response response, Session session) {
      loggedOut = true;
    }

    @Override
    public AuthenticationResult restoreRequest(Request request, Session session) {
      restored = true;
      return restoreResult;
    }

    @Override
    boolean handleSAML2Response(Request request, Response response, LoginConfig loginConfig, boolean postBinding) {
      saml2Handled = true;
      saml2PostBinding = postBinding;
      return saml2Authenticates;
    }

    @Override
    protected void register(Request request,
                            HttpServletResponse response,
                            Principal principal,
                            String authType,
                            String username,
                            String password,
                            boolean alwaysUseSession,
                            boolean cache) {
      registered = true;
    }
  }

  /**
   * Collects the error messages logged by the SAML library.
   */
  private static class ErrorAppender extends AppenderSkeleton {

    private final List<String> messages = new ArrayList<>();

    @Override
    protected void append(LoggingEvent event) {
      if (event.getLevel().isGreaterOrEqual(Level.ERROR)) {
        messages.add(event.getRenderedMessage());
      }
    }

    @Override
    public boolean requiresLayout() {
      return false;
    }

    @Override
    public void close() {
      // Nothing to release
    }
  }
}
