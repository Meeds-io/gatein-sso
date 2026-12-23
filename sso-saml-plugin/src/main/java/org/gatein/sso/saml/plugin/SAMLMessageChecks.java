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
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.exoplatform.services.log.ExoLogger;
import org.exoplatform.services.log.Log;
import org.picketlink.common.constants.GeneralConstants;
import org.picketlink.identity.federation.api.saml.v2.request.SAML2Request;
import org.picketlink.identity.federation.api.saml.v2.response.SAML2Response;
import org.picketlink.identity.federation.saml.v2.protocol.LogoutRequestType;
import org.picketlink.identity.federation.saml.v2.protocol.StatusResponseType;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2LogOutHandler;
import org.picketlink.identity.federation.web.util.PostBindingUtil;
import org.picketlink.identity.federation.web.util.RedirectBindingUtil;

import jakarta.servlet.ServletRequest;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The checks that the service provider applies to a SAML message before the
 * handler chain processes it, shared by the valves and the logout filter.
 */
public final class SAMLMessageChecks {

  /**
   * The system property that enables the back-channel logout of the service
   * provider. It is off unless the property is {@code true}.
   * <p>
   * Set to {@code true}, a logout request marked as back-channel is processed
   * without its signature checked, because identity providers such as
   * PicketLink send it unsigned. It is therefore accepted only from the
   * addresses listed in the
   * {@link #BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY} property.
   */
  public static final String  BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY = "gatein.sso.saml.backchannel.logout.enabled";

  /**
   * The system property that lists, separated by commas, the IP addresses from
   * which a back-channel logout is accepted while
   * {@link #BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY} is {@code true}. A logout
   * request accepted this way is processed without its signature checked. An
   * empty or missing list accepts no back-channel message. Each entry is an IP
   * address literal: a host name is never resolved and a range is not
   * supported. The address compared is the remote address of the request. The
   * platform's Tomcat ships {@code RemoteIpValve}, which replaces it with the
   * value of the {@code X-Forwarded-For} header when the direct peer is one of
   * its trusted proxies ({@code internalProxies}, by default every private
   * range): {@code internalProxies} must therefore be restricted to the real
   * reverse proxies before the back-channel logout is enabled. The zone of an
   * IPv6 address is not compared.
   */
  public static final String  BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY =
                                                                             "gatein.sso.saml.backchannel.logout.allowed.addresses";

  /**
   * The warning logged when a SAML message is refused because it carries the
   * back-channel logout parameter and the back-channel logout is not enabled.
   */
  public static final String  BACK_CHANNEL_LOGOUT_DISABLED_WARNING = "SAML message refused: back-channel logout is not enabled ("
                                                                     + BACK_CHANNEL_LOGOUT_ENABLED_PROPERTY + ").";

  /**
   * The warning logged when a SAML message carrying the back-channel logout
   * parameter comes from an address that is not listed, while the back-channel
   * logout is enabled.
   */
  public static final String  BACK_CHANNEL_LOGOUT_ADDRESS_WARNING  = "SAML message refused: back-channel logout is not allowed from this address ("
                                                                     + BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY + ").";

  /**
   * The warning logged when a message received in the SAML response parameter
   * carries the back-channel logout parameter.
   */
  public static final String  RESPONSE_PARAMETER_WARNING           = "SAML message refused: unexpected parameter for a SAML response.";

  /**
   * The warning logged when a message received in the SAML request parameter is
   * not a logout request.
   */
  public static final String  REQUEST_KIND_WARNING                 = "SAML message refused: unexpected kind for the SAML request parameter.";

  /**
   * The warning logged when a message received in the SAML response parameter
   * is not a SAML response.
   */
  public static final String  RESPONSE_KIND_WARNING                = "SAML message refused: unexpected kind for the SAML response parameter.";

  /**
   * The warning logged when a request carries a signature and a SAML message
   * that is not carried only by its query string.
   */
  public static final String  SIGNED_REDIRECT_MESSAGE_WARNING      = "SAML message refused: a signed redirect message is processed only as its query string carries it.";

  /**
   * The names of the parameters that the verification of the signature of a
   * redirect message reads in the query string.
   */
  private static final List<String> SIGNED_QUERY_NAMES               = List.of(GeneralConstants.SAML_REQUEST_KEY,
                                                                             GeneralConstants.SAML_RESPONSE_KEY,
                                                                             GeneralConstants.SAML_SIGNATURE_REQUEST_KEY,
                                                                             GeneralConstants.SAML_SIG_ALG_REQUEST_KEY,
                                                                             GeneralConstants.RELAY_STATE);

  /**
   * An IPv4 address written as four decimal numbers.
   */
  private static final Pattern        IPV4_LITERAL                     =
                                                   Pattern.compile("((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)");

  /**
   * The characters of an IPv6 address, with its optional zone: before the zone,
   * a text that holds a colon and does not start with a dot. A host name with no
   * colon does not match. A text such as {@code cafe:8080} matches and is then
   * refused by {@link InetAddress#getByName}, which looks up no text that starts
   * with a hexadecimal digit or a colon and holds a colon.
   */
  private static final Pattern        IPV6_LITERAL                     =
                                                   Pattern.compile("(?=[^%]*:)[0-9a-fA-F:][0-9a-fA-F:.]*(%[0-9a-zA-Z_.-]+)?");

  private static final Log            LOG                              = ExoLogger.getLogger(SAMLMessageChecks.class);

  /**
   * The entries of the list of allowed addresses already reported as ignored.
   */
  private static final Set<String>    REPORTED_ENTRIES                 = ConcurrentHashMap.newKeySet();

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
   *         the back-channel logout is not enabled, or from an address that the
   *         {@link #BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY} property
   *         does not list
   */
  public static boolean isBackChannelLogoutRefused(ServletRequest request) {
    return carriesBackChannelLogoutParameter(request)
           && !(isBackChannelLogoutEnabled() && isFromAllowedAddress(request));
  }

  /**
   * @return the warning to log when {@link #isBackChannelLogoutRefused} refuses
   *         a message
   */
  public static String backChannelLogoutRefusalWarning() {
    return isBackChannelLogoutEnabled() ? BACK_CHANNEL_LOGOUT_ADDRESS_WARNING : BACK_CHANNEL_LOGOUT_DISABLED_WARNING;
  }

  /**
   * Tells whether a request that carries a signature parameter must be refused.
   * The signature of a message of the redirect binding covers its query
   * string, so a message is processed only as the query string carries it. A
   * request that carries a signature parameter is accepted when all of these
   * hold:
   * <ul>
   * <li>its method is GET</li>
   * <li>its query string carries exactly one of the SAML request and SAML
   * response parameters, and the signature parameter once, and at most once the
   * signature algorithm parameter and the relay state parameter, each of them
   * under its exact name</li>
   * <li>the request has no parameter of the other kind of message, whether it
   * comes from the query string or from the body</li>
   * <li>the value that the servlet reports for the message parameter is the
   * single value that the query string carries, once decoded, and the same
   * holds for the relay state parameter, which the servlet reports only when
   * the query string carries it</li>
   * </ul>
   * A request without a signature parameter is not concerned.
   *
   * @param request the request that carries a SAML message
   * @return true if the request carries a signature parameter and does not meet
   *         these conditions
   */
  public static boolean isSignedRedirectMessageRefused(HttpServletRequest request) {
    Map<String, String[]> parameters = request.getParameterMap();
    return parameters != null
           && parameters.containsKey(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY)
           && !isCarriedOnlyByTheQueryString(request, parameters);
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

  private static boolean isFromAllowedAddress(ServletRequest request) {
    InetAddress remoteAddress = toAddress(request.getRemoteAddr());
    String allowedAddresses = System.getProperty(BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY, "");
    boolean allowed = false;
    for (String entry : allowedAddresses.split(",")) {
      String value = entry.trim();
      if (value.isEmpty()) {
        continue;
      }
      InetAddress address = toAddress(value);
      if (address == null) {
        if (REPORTED_ENTRIES.add(value)) {
          LOG.warn("The entry '{}' of {} is ignored: it is not an IP address.",
                   value,
                   BACK_CHANNEL_LOGOUT_ALLOWED_ADDRESSES_PROPERTY);
        }
      } else if (address.equals(remoteAddress)) {
        allowed = true;
      }
    }
    return allowed;
  }

  /**
   * Reads an IP address literal, without any name resolution.
   *
   * @param literal the text of the address
   * @return the address, or null when the text is not an IP address literal
   */
  private static InetAddress toAddress(String literal) {
    if (literal == null) {
      return null;
    }
    String address = literal.startsWith("[") && literal.endsWith("]") ? literal.substring(1, literal.length() - 1) : literal;
    if (!IPV4_LITERAL.matcher(address).matches() && !IPV6_LITERAL.matcher(address).matches()) {
      return null;
    }
    try {
      // No name service is queried for an address literal
      return InetAddress.getByName(address);
    } catch (UnknownHostException e) {
      LOG.debug("Not an IP address literal.", e);
      return null;
    }
  }

  private static boolean isCarriedOnlyByTheQueryString(HttpServletRequest request, Map<String, String[]> parameters) {
    String queryString = request.getQueryString();
    if (!"GET".equals(request.getMethod()) || queryString == null) {
      return false;
    }
    Map<String, List<String>> carried = carriedByTheQueryString(queryString);
    if (carried == null) {
      return false;
    }
    List<String> requests = carried.get(GeneralConstants.SAML_REQUEST_KEY);
    List<String> responses = carried.get(GeneralConstants.SAML_RESPONSE_KEY);
    if (requests.size() + responses.size() != 1
        || carried.get(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY).size() != 1
        || carried.get(GeneralConstants.SAML_SIG_ALG_REQUEST_KEY).size() > 1
        || carried.get(GeneralConstants.RELAY_STATE).size() > 1) {
      return false;
    }
    boolean isRequest = !requests.isEmpty();
    String name = isRequest ? GeneralConstants.SAML_REQUEST_KEY : GeneralConstants.SAML_RESPONSE_KEY;
    String otherName = isRequest ? GeneralConstants.SAML_RESPONSE_KEY : GeneralConstants.SAML_REQUEST_KEY;
    return !parameters.containsKey(otherName)
           && isSingleValue(parameters.get(name), carried.get(name).get(0))
           && isRelayStateCarried(parameters, carried.get(GeneralConstants.RELAY_STATE));
  }

  /**
   * @param parameters the parameters that the servlet reports
   * @param carried the values of the relay state parameter in the query string,
   *          at most one
   * @return true if the servlet reports the relay state only when the query
   *         string carries it, with the same single value
   */
  private static boolean isRelayStateCarried(Map<String, String[]> parameters, List<String> carried) {
    if (carried.isEmpty()) {
      return !parameters.containsKey(GeneralConstants.RELAY_STATE);
    }
    return isSingleValue(parameters.get(GeneralConstants.RELAY_STATE), carried.get(0));
  }

  private static boolean isSingleValue(String[] values, String expected) {
    return values != null && values.length == 1 && values[0].equals(expected);
  }

  /**
   * Reads, for each of the names that the verification of the signature reads,
   * the decoded values that the query string carries under that exact name.
   *
   * @param queryString the raw query string
   * @return the values by name, or null when a name of the query string cannot
   *         be told from the names that the verification reads: it is decoded
   *         to one of them without being it, it is found inside another name or
   *         a value, it is one of them and carries no value, or it cannot be
   *         decoded
   */
  private static Map<String, List<String>> carriedByTheQueryString(String queryString) {
    Map<String, List<String>> carried = new HashMap<>();
    try {
      for (String name : SIGNED_QUERY_NAMES) {
        List<String> values = new ArrayList<>();
        int decodedNames = 0;
        for (String segment : queryString.split("&", -1)) {
          int separator = segment.indexOf('=');
          String rawName = separator < 0 ? segment : segment.substring(0, separator);
          if (URLDecoder.decode(rawName, StandardCharsets.UTF_8).equals(name)) {
            decodedNames++;
          }
          if (separator >= 0 && rawName.equals(name)) {
            values.add(URLDecoder.decode(segment.substring(separator + 1), StandardCharsets.UTF_8));
          }
        }
        if (decodedNames != values.size() || occurrences(queryString, name + "=") != values.size()) {
          return null;
        }
        carried.put(name, values);
      }
    } catch (IllegalArgumentException e) {
      LOG.debug("The query string of the SAML message cannot be decoded.", e);
      return null;
    }
    return carried;
  }

  private static int occurrences(String text, String token) {
    int count = 0;
    for (int index = text.indexOf(token); index >= 0; index = text.indexOf(token, index + 1)) {
      count++;
    }
    return count;
  }

}
