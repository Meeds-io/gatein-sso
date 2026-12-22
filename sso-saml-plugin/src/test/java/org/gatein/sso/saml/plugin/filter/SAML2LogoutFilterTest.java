/**
 * This file is part of the Meeds project (https://meeds.io/).
 *
 * Copyright (C) 2020 - 2025 Meeds Association contact@meeds.io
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
package org.gatein.sso.saml.plugin.filter;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.gatein.sso.saml.plugin.LogCapture;
import org.gatein.sso.saml.plugin.SAMLMessageChecks;
import org.gatein.sso.saml.plugin.SamlResponseFixture;
import org.mockito.internal.verification.VerificationModeFactory;
import org.picketlink.common.constants.GeneralConstants;
import org.picketlink.identity.federation.web.core.SessionManager;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2LogOutHandler;

import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import junit.framework.TestCase;

public class SAML2LogoutFilterTest extends TestCase {

  /**
   * The back-channel logout parameter of a logout request
   */
  private static final String   LOGOUT_PARAMETER = SAML2LogOutHandler.BACK_CHANNEL_LOGOUT;

  private Path                  directory;

  private SamlResponseFixture   fixture;

  private HttpServletRequest    request;

  private HttpServletResponse   response;

  private HttpSession           httpSession;

  private RequestDispatcher     errorPage;

  private final Map<String, Object> sessionAttributes = new HashMap<>();

  private final LogCapture          filterLog         = new LogCapture(SAML2LogoutFilter.class);

  @Override
  protected void setUp() throws Exception {
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY);
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY);
    SamlResponseFixture.RecordingHandler.clear();
    filterLog.start();
  }

  @Override
  protected void tearDown() throws Exception {
    filterLog.stop();
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY);
    System.clearProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY);
    if (directory != null) {
      try (Stream<Path> files = Files.walk(directory)) {
        files.sorted(Comparator.reverseOrder()).forEach(file -> file.toFile().delete());
      }
    }
  }

  public void testLogoutProcessStep1() throws Exception {
    // Given
    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    HttpSession httpSession = mock(HttpSession.class);
    FilterChain chain = mock(FilterChain.class);

    FilterConfig filterConfig = mock(FilterConfig.class);
    ServletContext servletContext = mock(ServletContext.class);

    SAML2LogoutFilter saml2LogoutFilter = spy(new SAML2LogoutFilter());

    // When
    when(request.getRequestURI()).thenReturn("/portal/logout");
    when(request.getRemoteUser()).thenReturn("root");
    when(request.getSession()).thenReturn(httpSession);
    when(filterConfig.getServletContext()).thenReturn(servletContext);
    when(servletContext.getServletContextName()).thenReturn("portal");
    when(servletContext.getContextPath()).thenReturn("/portal");
    doReturn(getClass().getResource("/picketlink-sp.xml")
                       .getPath()).when(saml2LogoutFilter).getInitParameter("CONFIG_FILE");
    when(servletContext.getResourceAsStream(startsWith("file:/"))).thenReturn(getClass().getResource("/picketlink-sp.xml")
                                                                                        .openStream());
    doReturn("users").when(saml2LogoutFilter).getInitParameter(GeneralConstants.ROLES);

    when(filterConfig.getInitParameter(GeneralConstants.ROLE_VALIDATOR)).thenReturn("org.picketlink.identity.federation.web.roles.DefaultRoleValidator");
    System.setProperty("picketlink.keystore", getClass().getResource("/jbid_test_keystore.jks").getPath());

    saml2LogoutFilter.init(filterConfig);
    saml2LogoutFilter.doFilter(request, response, chain);

    verify(httpSession, VerificationModeFactory.times(1)).setAttribute(eq(SAML2LogoutFilter.SAML_LOGOUT_ATTRIBUTE),
                                                                       eq("/portal/logout"));
  }

  public void testLogoutProcessStep2() throws Exception {
    // Given
    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    HttpSession httpSession = mock(HttpSession.class);
    FilterChain chain = mock(FilterChain.class);

    FilterConfig filterConfig = mock(FilterConfig.class);
    ServletContext servletContext = mock(ServletContext.class);

    SAML2LogoutFilter saml2LogoutFilter = mock(SAML2LogoutFilter.class);

    // When
    when(request.getRequestURI()).thenReturn("/portal");
    when(httpSession.getAttribute(SAML2LogoutFilter.SAML_LOGOUT_ATTRIBUTE)).thenReturn("/portal?portal:action=Logout");
    when(request.getRemoteUser()).thenReturn("root");
    when(request.getSession()).thenReturn(httpSession);
    when(filterConfig.getServletContext()).thenReturn(servletContext);
    when(servletContext.getServletContextName()).thenReturn("portal");
    when(servletContext.getContextPath()).thenReturn("/portal");
    when(saml2LogoutFilter.getInitParameter("CONFIG_FILE")).thenReturn(getClass().getResource("/picketlink-sp.xml")
                                                                                                .getPath());
    when(servletContext.getResourceAsStream(startsWith("file:/"))).thenReturn(getClass().getResource("/picketlink-sp.xml")
                                                                                        .openStream());
    when(saml2LogoutFilter.getInitParameter(GeneralConstants.ROLES)).thenReturn("users");
    when(filterConfig.getInitParameter(GeneralConstants.ROLE_VALIDATOR)).thenReturn("org.picketlink.identity.federation.web.roles.DefaultRoleValidator");
    System.setProperty("picketlink.keystore", getClass().getResource("/jbid_test_keystore.jks").getPath());

    doCallRealMethod().when(saml2LogoutFilter).doFilter(request, response, chain);
    doCallRealMethod().when(saml2LogoutFilter).initImpl();

    saml2LogoutFilter.init(filterConfig);
    saml2LogoutFilter.doFilter(request, response, chain);

    verify(response, VerificationModeFactory.times(1)).sendRedirect(eq("/portal?portal:action=Logout"));
  }

  public void testLogoutProcessStep3AndStep4() throws Exception {
    // Given
    HttpServletRequest request = mock(HttpServletRequest.class);
    HttpServletResponse response = mock(HttpServletResponse.class);
    HttpSession httpSession = mock(HttpSession.class);
    FilterChain chain = mock(FilterChain.class);

    FilterConfig filterConfig = mock(FilterConfig.class);
    ServletContext servletContext = mock(ServletContext.class);

    SAML2LogoutFilter saml2LogoutFilter = mock(SAML2LogoutFilter.class);

    // When
    when(request.getRequestURI()).thenReturn("/portal/logout");
    when(httpSession.getAttribute(SAML2LogoutFilter.SAML_LOGOUT_ATTRIBUTE)).thenReturn("/portal/logout");
    when(request.getRemoteUser()).thenReturn("root");
    when(request.getSession()).thenReturn(httpSession);
    when(filterConfig.getServletContext()).thenReturn(servletContext);
    when(servletContext.getServletContextName()).thenReturn("portal");
    when(servletContext.getContextPath()).thenReturn("/portal");
    when(saml2LogoutFilter.getInitParameter("CONFIG_FILE")).thenReturn(getClass().getResource("/picketlink-sp.xml")
                                                                                                .getPath());
    when(servletContext.getResourceAsStream(startsWith("file:/"))).thenReturn(getClass().getResource("/picketlink-sp.xml")
                                                                                        .openStream());
    when(saml2LogoutFilter.getInitParameter(GeneralConstants.ROLES)).thenReturn("users");
    when(filterConfig.getInitParameter(GeneralConstants.ROLE_VALIDATOR)).thenReturn("org.picketlink.identity.federation.web.roles.DefaultRoleValidator");
    System.setProperty("picketlink.keystore", getClass().getResource("/jbid_test_keystore.jks").getPath());

    doCallRealMethod().when(saml2LogoutFilter).doFilter(request, response, chain);
    doCallRealMethod().when(saml2LogoutFilter).initImpl();

    saml2LogoutFilter.init(filterConfig);
    saml2LogoutFilter.doFilter(request, response, chain);

    verify(chain, VerificationModeFactory.times(1)).doFilter(request, response);
    verify(httpSession, VerificationModeFactory.times(1)).invalidate();
  }

  public void testUnsignedLogoutRequestByPostIsRefusedBeforeTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedLogoutRequestByGetIsRefusedBeforeTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().unsignedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedResponseByPostIsRefusedBeforeTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedResponseByGetIsRefusedBeforeTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().unsignedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedResponseByPostIsRefusedBeforeTheAuthenticationHandler() throws Exception {
    SAML2LogoutFilter filter = startFilter(authenticationBeforeValidation());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedResponseByGetIsRefusedBeforeTheAuthenticationHandler() throws Exception {
    SAML2LogoutFilter filter = startFilter(authenticationBeforeValidation());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().unsignedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testAuthenticationRequestInRequestParameterByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedAuthenticationRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.REQUEST_KIND_WARNING);
  }

  public void testAuthenticationRequestInRequestParameterByGetIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().unsignedAuthenticationRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.REQUEST_KIND_WARNING);
  }

  public void testSignedLogoutRequestByPostReachesTheOtherHandlersWhenValidationIsConfiguredLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testSignedLogoutRequestByGetReachesTheOtherHandlersWhenValidationIsConfiguredLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().signedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testSignedResponseReachesTheOtherHandlersWhenValidationIsConfiguredLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("ResponseType");
  }

  public void testSignedLogoutResponseReachesTheOtherHandlersWhenValidationIsConfiguredLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("StatusResponseType");
  }

  public void testLogoutRequestSignedInTheQueryStringReachesTheOtherHandlersWhenValidationIsConfiguredLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("GET");
    String xml = fixture().unsignedLogoutRequest();
    receiveSignatureInTheQueryString(xml, fixture().signedRedirectQuery(xml));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testLogoutRequestSignedInTheQueryStringWithAnUntrustedKeyIsRefusedBeforeTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    receivePortalLogoutRequest("GET");
    String xml = fixture().unsignedLogoutRequest();
    receiveSignatureInTheQueryString(xml, fixture().redirectQuerySignedWithUntrustedKey(xml));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedResponseIsRefusedBeforeTheOtherHandlersOfTheHandlersFile() throws Exception {
    SAML2LogoutFilter filter = startFilter(fixture().configurationFileWithoutHandlers(true), handlersFileWithValidationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testUnsignedLogoutRequestIsRefusedBeforeTheOtherHandlersOfTheHandlersFile() throws Exception {
    SAML2LogoutFilter filter = startFilter(fixture().configurationFileWithoutHandlers(true), handlersFileWithValidationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedByTheChain();
  }

  public void testSignedLogoutRequestReachesTheOtherHandlersOfTheHandlersFileWhenValidationIsListedLast() throws Exception {
    SAML2LogoutFilter filter = startFilter(fixture().configurationFileWithoutHandlers(true), handlersFileWithValidationLast());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testSAML11ResponseByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(SamlResponseFixture.saml11Response()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.RESPONSE_KIND_WARNING);
  }

  public void testSAML11ResponseByGetIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.redirectBinding(SamlResponseFixture.saml11Response()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.RESPONSE_KIND_WARNING);
  }

  public void testSignedRedirectRequestSentByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    receiveSignedRedirect("POST",
                          fixture().signedRedirectQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                 SamlResponseFixture.postBinding(xml)));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithTheOtherMessageParameterIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    String message = SamlResponseFixture.redirectBinding(xml);
    String otherMessage = SamlResponseFixture.redirectBinding(fixture().signedLogoutResponse());
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY, message);
    parameters.put(GeneralConstants.SAML_RESPONSE_KEY, new String[] { otherMessage });
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml) + "&"
                                + SamlResponseFixture.queryParameter(GeneralConstants.SAML_RESPONSE_KEY, otherMessage),
                          parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithADuplicatedMessageParameterIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    String message = SamlResponseFixture.redirectBinding(xml);
    String other = SamlResponseFixture.redirectBinding(fixture().signedLogoutRequest());
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY, message);
    parameters.put(GeneralConstants.SAML_REQUEST_KEY, new String[] { message, other });
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml) + "&"
                                + SamlResponseFixture.queryParameter(GeneralConstants.SAML_REQUEST_KEY, other),
                          parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectMessageMissingFromTheQueryStringIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().signedLogoutResponse();
    receiveSignedRedirect("GET",
                          SamlResponseFixture.queryParameter(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY, "other"),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_RESPONSE_KEY,
                                                                 SamlResponseFixture.redirectBinding(xml)));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithADuplicatedSignatureIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                              SamlResponseFixture.redirectBinding(xml));
    parameters.put(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY, new String[] { "", "" });
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml) + "&"
                                + SamlResponseFixture.queryParameter(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY, "other"),
                          parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWhoseParameterDiffersFromTheQueryIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                 SamlResponseFixture.redirectBinding(fixture().signedLogoutRequest())));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithALookAlikeParameterNameIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    receiveSignedRedirect("GET",
                          "X" + fixture().signedRedirectQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                 SamlResponseFixture.redirectBinding(fixture().signedLogoutRequest())));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithAnEncodedParameterNameIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml).replace("SAMLRequest=", "SAML%52equest="),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                 SamlResponseFixture.redirectBinding(xml)));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectResponseByGetReachesTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().signedLogoutResponse();
    receiveSignedRedirect("GET",
                          fixture().signedRedirectResponseQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_RESPONSE_KEY,
                                                                 SamlResponseFixture.redirectBinding(xml)));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("StatusResponseType");
  }

  public void testSignedRedirectResponseSentByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().signedLogoutResponse();
    receiveSignedRedirect("POST",
                          fixture().signedRedirectResponseQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_RESPONSE_KEY,
                                                                 SamlResponseFixture.postBinding(xml)));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectResponseWhoseParameterDiffersFromTheQueryIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().signedLogoutResponse();
    receiveSignedRedirect("GET",
                          fixture().signedRedirectResponseQuery(xml),
                          SamlResponseFixture.redirectParameters(GeneralConstants.SAML_RESPONSE_KEY,
                                                                 SamlResponseFixture.redirectBinding(fixture().unsignedResponse())));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testLogoutRequestInResponseParameterByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.RESPONSE_KIND_WARNING);
  }

  public void testLogoutRequestInResponseParameterByGetIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().signedLogoutRequest()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.RESPONSE_KIND_WARNING);
  }

  public void testResponseInRequestParameterByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.REQUEST_KIND_WARNING);
  }

  public void testResponseInRequestParameterByGetIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("GET");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.redirectBinding(fixture().signedResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.REQUEST_KIND_WARNING);
  }

  public void testLogoutResponseInRequestParameterByPostIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutResponse()));

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.REQUEST_KIND_WARNING);
  }

  public void testLogoutRequestWithLogoutParameterIsRefusedByDefault() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_DISABLED_WARNING);
  }

  public void testLogoutRequestWithLogoutParameterIsRefusedWhenBackChannelLogoutIsDisabled() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "false");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_DISABLED_WARNING);
  }

  public void testLogoutRequestWithLogoutParameterReachesTheChainWhenBackChannelLogoutIsEnabled() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "192.0.2.1, 192.0.2.10");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getRemoteAddr()).thenReturn("192.0.2.10");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedLogoutRequest()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testSignedLogoutRequestWithLogoutParameterReachesTheChainWhenBackChannelLogoutIsEnabled() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "192.0.2.1, 192.0.2.10");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getRemoteAddr()).thenReturn("192.0.2.10");
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedLogoutRequest()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testBackChannelLogoutWithoutAllowedAddressIsRefused() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receiveBackChannelLogoutRequest("192.0.2.10");

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ADDRESS_WARNING);
  }

  public void testBackChannelLogoutFromAnAddressNotListedIsRefused() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "192.0.2.1,2001:db8::1");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receiveBackChannelLogoutRequest("192.0.2.10");

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ADDRESS_WARNING);
  }

  public void testBackChannelLogoutFromAnIPv6AddressListedInAnotherFormReachesTheChain() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "::1");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receiveBackChannelLogoutRequest("0:0:0:0:0:0:0:1");

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testResponseWithLogoutParameterIsRefusedWhenBackChannelLogoutIsEnabled() throws Exception {
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY, "true");
    System.setProperty(SAMLMessageChecks.BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "192.0.2.10");
    SAML2LogoutFilter filter = startFilter(validationFirst());
    receivePortalLogoutRequest("POST");
    when(request.getRemoteAddr()).thenReturn("192.0.2.10");
    when(request.getParameter(GeneralConstants.SAML_RESPONSE_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().signedResponse()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.RESPONSE_PARAMETER_WARNING);
  }

  private void receiveBackChannelLogoutRequest(String remoteAddress) throws Exception {
    receivePortalLogoutRequest("POST");
    when(request.getRemoteAddr()).thenReturn(remoteAddress);
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.postBinding(fixture().unsignedLogoutRequest()));
    when(request.getParameter(LOGOUT_PARAMETER)).thenReturn(LOGOUT_PARAMETER);
  }

  private SamlResponseFixture fixture() throws Exception {
    if (fixture == null) {
      directory = Files.createTempDirectory(Path.of("target"), "saml-filter-");
      fixture = SamlResponseFixture.create(directory);
    }
    return fixture;
  }

  private String validationLast() throws Exception {
    return fixture().configurationFile(true,
                                       SamlResponseFixture.RECORDING_HANDLER,
                                       SamlResponseFixture.AUTHENTICATION_HANDLER,
                                       SamlResponseFixture.VALIDATION_HANDLER);
  }

  private String authenticationBeforeValidation() throws Exception {
    return fixture().configurationFile(true,
                                       SamlResponseFixture.AUTHENTICATION_HANDLER,
                                       SamlResponseFixture.VALIDATION_HANDLER,
                                       SamlResponseFixture.RECORDING_HANDLER);
  }

  /**
   * A logout request of the redirect binding whose signature is in the query
   * string, as the validation handler reads it
   */
  private void receiveSignatureInTheQueryString(String xml, String queryString) throws Exception {
    when(request.getParameter(GeneralConstants.SAML_REQUEST_KEY)).thenReturn(SamlResponseFixture.redirectBinding(xml));
    when(request.getQueryString()).thenReturn(queryString);
    when(request.getParameterMap()).thenReturn(Map.of(GeneralConstants.SAML_REQUEST_KEY,
                                                      new String[] { SamlResponseFixture.redirectBinding(xml) },
                                                      GeneralConstants.SAML_SIG_ALG_REQUEST_KEY,
                                                      new String[] { "" },
                                                      GeneralConstants.SAML_SIGNATURE_REQUEST_KEY,
                                                      new String[] { "" }));
  }

  /**
   * The content of the handlers file of the web application, for a
   * configuration that lists no handler
   */
  private String handlersFileWithValidationLast() {
    return SamlResponseFixture.handlersFile(SamlResponseFixture.RECORDING_HANDLER,
                                            SamlResponseFixture.AUTHENTICATION_HANDLER,
                                            SamlResponseFixture.VALIDATION_HANDLER);
  }

  public void testSignedRedirectRequestWithARelayStateReachesTheOtherHandlers() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    String relayState = "/portal/home";
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                              SamlResponseFixture.redirectBinding(xml));
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { relayState });
    receiveSignedRedirect("GET", fixture().signedRedirectQuery(xml, relayState), parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertHandled("LogoutRequestType");
  }

  public void testSignedRedirectRequestWhoseRelayStateDiffersFromTheQueryIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    String relayState = "/portal/home";
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                              SamlResponseFixture.redirectBinding(xml));
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { "/portal/other" });
    receiveSignedRedirect("GET", fixture().signedRedirectQuery(xml, relayState), parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithADuplicatedRelayStateIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    String relayState = "/portal/home";
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                              SamlResponseFixture.redirectBinding(xml));
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { relayState, "/portal/other" });
    receiveSignedRedirect("GET",
                          fixture().signedRedirectQuery(xml, relayState) + "&"
                                + SamlResponseFixture.queryParameter(GeneralConstants.RELAY_STATE, "/portal/other"),
                          parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  public void testSignedRedirectRequestWithARelayStateOutsideTheQueryIsRefused() throws Exception {
    SAML2LogoutFilter filter = startFilter(validationLast());
    String xml = fixture().unsignedLogoutRequest();
    Map<String, String[]> parameters = SamlResponseFixture.redirectParameters(GeneralConstants.SAML_REQUEST_KEY,
                                                                              SamlResponseFixture.redirectBinding(xml));
    parameters.put(GeneralConstants.RELAY_STATE, new String[] { "/portal/other" });
    receiveSignedRedirect("GET", fixture().signedRedirectQuery(xml), parameters);

    filter.doFilter(request, response, mock(FilterChain.class));

    assertRefusedWithForbiddenStatus(SAMLMessageChecks.SIGNED_REDIRECT_MESSAGE_WARNING);
  }

  /**
   * A message of the redirect binding that carries a signature parameter: the
   * request reports the method, the query string and the parameters as given
   */
  private void receiveSignedRedirect(String method, String queryString, Map<String, String[]> parameters) {
    receivePortalLogoutRequest(method);
    SamlResponseFixture.receive(request, method, queryString, parameters);
  }

  private String validationFirst() throws Exception {
    return fixture().configurationFile(true, SamlResponseFixture.VALIDATION_HANDLER, SamlResponseFixture.RECORDING_HANDLER);
  }

  /**
   * Starts the filter the way the container starts it, with its configuration
   * read from a generated file.
   */
  private SAML2LogoutFilter startFilter(String configurationFile) throws Exception {
    return startFilter(configurationFile, null);
  }

  /**
   * Starts the filter with the handlers file of the web application, which the
   * filter reads when its configuration lists no handler.
   */
  private SAML2LogoutFilter startFilter(String configurationFile, String handlersFile) throws Exception {
    FilterConfig filterConfig = mock(FilterConfig.class);
    ServletContext servletContext = mock(ServletContext.class);
    when(filterConfig.getServletContext()).thenReturn(servletContext);
    if (handlersFile != null) {
      when(servletContext.getResourceAsStream(GeneralConstants.HANDLER_CONFIG_FILE_LOCATION)).thenAnswer(invocation -> new ByteArrayInputStream(handlersFile.getBytes(StandardCharsets.UTF_8)));
    }
    when(servletContext.getServletContextName()).thenReturn("portal");
    when(servletContext.getContextPath()).thenReturn("/portal");
    SAML2LogoutFilter filter = spy(new SAML2LogoutFilter());
    doReturn(configurationFile).when(filter).getInitParameter("CONFIG_FILE");
    doReturn("users").when(filter).getInitParameter(GeneralConstants.ROLES);
    filter.init(filterConfig);
    return filter;
  }

  /**
   * A request of the logout of the portal, in the first step of the logout, that
   * receives a SAML message
   */
  private void receivePortalLogoutRequest(String method) {
    request = mock(HttpServletRequest.class);
    response = mock(HttpServletResponse.class);
    httpSession = mock(HttpSession.class);
    errorPage = mock(RequestDispatcher.class);
    when(request.getRequestURI()).thenReturn("/portal/logout");
    when(request.getRemoteUser()).thenReturn("root");
    when(request.getMethod()).thenReturn(method);
    when(request.getSession()).thenReturn(httpSession);
    when(request.getSession(true)).thenReturn(httpSession);
    when(request.getRequestDispatcher(anyString())).thenReturn(errorPage);
    ServletContext sessionContext = mock(ServletContext.class);
    when(sessionContext.getContextPath()).thenReturn("/portal");
    SessionManager sessionManager = new SessionManager(sessionContext, listener -> {
      // The session listener is not needed
    });
    when(sessionContext.getAttribute("SESSION_MANAGER")).thenReturn(sessionManager);
    when(httpSession.getServletContext()).thenReturn(sessionContext);
    when(request.getSession(false)).thenReturn(httpSession);
    sessionAttributes.clear();
    when(httpSession.getAttribute(anyString())).thenAnswer(invocation -> sessionAttributes.get(invocation.<String> getArgument(0)));
    doAnswer(invocation -> sessionAttributes.put(invocation.getArgument(0), invocation.getArgument(1))).when(httpSession)
                                                                                                        .setAttribute(anyString(), any());
  }

  /**
   * The chain refuses the message: the processing fails, and the user is
   * forwarded to the error page of the configuration
   */
  private void assertRefusedByTheChain() throws Exception {
    assertTrue(SamlResponseFixture.RecordingHandler.handled().isEmpty());
    verify(errorPage).forward(any(), any());
    verify(response, never()).sendError(anyInt());
    assertNull(sessionAttributes.get(GeneralConstants.PRINCIPAL_ID));
  }

  /**
   * The filter refuses the message with a forbidden status before the chain
   * processes it, and logs the warning of the refusal
   */
  private void assertRefusedWithForbiddenStatus(String warning) throws Exception {
    assertEquals(List.of(warning), filterLog.warnings());
    assertTrue(SamlResponseFixture.RecordingHandler.handled().isEmpty());
    verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
    verify(errorPage, never()).forward(any(), any());
    verify(httpSession, never()).setAttribute(eq(SAML2LogoutFilter.SAML_LOGOUT_ATTRIBUTE), any());
    assertNull(sessionAttributes.get(GeneralConstants.PRINCIPAL_ID));
  }

  private void assertHandled(String type) throws Exception {
    assertEquals(List.of(type), SamlResponseFixture.RecordingHandler.handled());
    verify(response, never()).sendError(anyInt());
    verify(errorPage, never()).forward(any(), any());
  }
}
