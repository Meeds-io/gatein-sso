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

import java.io.InputStream;

import org.exoplatform.services.log.ExoLogger;
import org.exoplatform.services.log.Log;
import org.picketlink.identity.federation.api.saml.v2.request.SAML2Request;
import org.picketlink.identity.federation.api.saml.v2.response.SAML2Response;
import org.picketlink.identity.federation.saml.v2.protocol.LogoutRequestType;
import org.picketlink.identity.federation.saml.v2.protocol.StatusResponseType;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2LogOutHandler;
import org.picketlink.identity.federation.web.util.PostBindingUtil;
import org.picketlink.identity.federation.web.util.RedirectBindingUtil;

import jakarta.servlet.ServletRequest;

/**
 * The checks that the service provider applies to a SAML message before the
 * handler chain processes it, shared by the valves and the logout filter.
 */
public final class SAMLMessageChecks {

  /**
   * The system property that enables the back-channel logout of the service
   * provider. It is off unless the property is {@code true}.
   */
  public static final String  BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY = "gatein.sso.saml.backchannel.logout.enabled";

  /**
   * The warning logged when a SAML message is refused because it carries the
   * back-channel logout parameter and the back-channel logout is not enabled
   */
  public static final String  BACK_CHANNEL_LOGOUT_DISABLED_WARNING = "SAML message refused: back-channel logout is not enabled ("
                                                                     + BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY + ").";

  /**
   * The warning logged when a message received in the SAML response parameter
   * carries the back-channel logout parameter
   */
  public static final String  RESPONSE_PARAMETER_WARNING           = "SAML message refused: unexpected parameter for a SAML response.";

  /**
   * The warning logged when a message received in the SAML request parameter is
   * not a logout request
   */
  public static final String  REQUEST_KIND_WARNING                 = "SAML message refused: unexpected kind for the SAML request parameter.";

  /**
   * The warning logged when a message received in the SAML response parameter
   * is not a SAML response
   */
  public static final String  RESPONSE_KIND_WARNING                = "SAML message refused: unexpected kind for the SAML response parameter.";

  private static final Log            LOG                              = ExoLogger.getLogger(SAMLMessageChecks.class);

  private SAMLMessageChecks() {
    // Utility class
  }

  /**
   * @return true if the back-channel logout of the service provider is enabled
   *         by the {@link #BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY} system property
   */
  public static boolean isBackChannelLogoutEnabled() {
    return Boolean.parseBoolean(System.getProperty(BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY));
  }

  /**
   * @param request the request that carries a SAML message
   * @return true if the request carries the back-channel logout parameter, with
   *         any value
   */
  public static boolean carriesBackChannelLogoutParameter(ServletRequest request) {
    return request.getParameter(SAML2LogOutHandler.BACK_CHANNEL_LOGOUT) != null;
  }

  /**
   * @param request the request that carries a SAML message
   * @return true if the request carries the back-channel logout parameter while
   *         the back-channel logout is not enabled
   */
  public static boolean isBackChannelLogoutRefused(ServletRequest request) {
    return carriesBackChannelLogoutParameter(request) && !isBackChannelLogoutEnabled();
  }

  /**
   * Tells whether a SAML request parameter holds a logout request: it is
   * decoded with the binding and parsed the way the processing of the request
   * does. The handler chain of the service provider acts on a logout request
   * only.
   *
   * @param samlRequest the value of the SAML request parameter
   * @param postBinding true if the request is carried by the POST binding
   * @return true if the parameter holds a message whose root is a logout
   *         request
   */
  public static boolean isLogoutRequest(String samlRequest, boolean postBinding) {
    try {
      InputStream dataStream = postBinding ? PostBindingUtil.base64DecodeAsStream(samlRequest)
                                           : RedirectBindingUtil.base64DeflateDecode(samlRequest);
      return new SAML2Request().getSAML2ObjectFromStream(dataStream) instanceof LogoutRequestType;
    } catch (Exception e) {
      LOG.debug("The SAML message cannot be read.", e);
      return false;
    }
  }

  /**
   * Tells whether a SAML response parameter holds a SAML response: it is
   * decoded with the binding and parsed the way the processing of the response
   * does.
   *
   * @param samlResponse the value of the SAML response parameter
   * @param postBinding true if the response is carried by the POST binding
   * @return true if the parameter holds a message whose root is a SAML response
   */
  public static boolean isSAMLResponse(String samlResponse, boolean postBinding) {
    try {
      InputStream dataStream = postBinding ? PostBindingUtil.base64DecodeAsStream(samlResponse)
                                           : RedirectBindingUtil.base64DeflateDecode(samlResponse);
      return new SAML2Response().getSAML2ObjectFromStream(dataStream) instanceof StatusResponseType;
    } catch (Exception e) {
      LOG.debug("The SAML message cannot be read.", e);
      return false;
    }
  }

}
