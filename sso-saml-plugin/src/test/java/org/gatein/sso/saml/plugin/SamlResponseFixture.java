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

import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.SignatureMethod;

import org.picketlink.common.constants.GeneralConstants;
import org.picketlink.common.util.DocumentUtil;
import org.picketlink.identity.federation.api.saml.v2.sig.SAML2Signature;
import org.picketlink.identity.federation.core.saml.v2.interfaces.SAML2HandlerRequest;
import org.picketlink.identity.federation.core.saml.v2.interfaces.SAML2HandlerResponse;
import org.picketlink.identity.federation.web.handlers.saml2.BaseSAML2Handler;
import org.picketlink.identity.federation.web.util.RedirectBindingSignatureUtil;
import org.w3c.dom.Document;

import jakarta.servlet.http.HttpServletRequest;

/**
 * The key material, the service provider configuration and the SAML messages
 * of the tests that run the PicketLink handler chain with signatures enabled.
 * Everything is generated when the fixture is created: a key pair and a
 * certificate for the identity provider, another key pair that the service
 * provider does not trust, a key store holding both of the service provider's
 * and the identity provider's, and the configuration that points to it.
 */
public final class SamlResponseFixture {

  public static final String  USER             = "john";

  public static final String  SERVICE_URL      = "http://localhost:8080";

  private static final String PASSWORD         = "changeit";

  private static final String SERVICE_ALIAS    = "sp";

  private static final String IDENTITY_ALIAS   = "idp";

  private static final String SAML_PROTOCOL    = "urn:oasis:names:tc:SAML:2.0:protocol";

  private static final String SAML_ASSERTION   = "urn:oasis:names:tc:SAML:2.0:assertion";

  /**
   * The class name of the handler that signs the user in
   */
  public static final String  AUTHENTICATION_HANDLER = "org.picketlink.identity.federation.web.handlers.saml2.SAML2AuthenticationHandler";

  /**
   * The class name of the handler that validates the signature of a message
   */
  public static final String  VALIDATION_HANDLER = "org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureValidationHandler";

  /**
   * The class name of the handler that records the messages that reach it
   */
  public static final String  RECORDING_HANDLER = RecordingHandler.class.getName();

  private final KeyPair       identityKeys;

  private final KeyPair       untrustedKeys;

  private final Path          configurationFile;

  private final Path          keyStoreFile;

  private int                 configurations;

  private SamlResponseFixture(KeyPair identityKeys, KeyPair untrustedKeys, Path configurationFile, Path keyStoreFile) {
    this.identityKeys = identityKeys;
    this.untrustedKeys = untrustedKeys;
    this.configurationFile = configurationFile;
    this.keyStoreFile = keyStoreFile;
  }

  /**
   * Generates the keys, the key store and the configuration in a directory.
   *
   * @param directory the directory that receives the generated files
   * @return the fixture
   * @throws GeneralSecurityException when a key, a certificate or the key
   *           store cannot be generated
   * @throws IOException when a file cannot be written
   */
  public static SamlResponseFixture create(Path directory) throws GeneralSecurityException, IOException {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    KeyPair serviceKeys = generator.generateKeyPair();
    KeyPair identityKeys = generator.generateKeyPair();
    KeyPair untrustedKeys = generator.generateKeyPair();

    Path keyStoreFile = directory.resolve("keystore");
    KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
    keyStore.load(null, null);
    keyStore.setKeyEntry(SERVICE_ALIAS,
                         serviceKeys.getPrivate(),
                         PASSWORD.toCharArray(),
                         new Certificate[] { selfSigned(serviceKeys, "sp") });
    keyStore.setCertificateEntry(IDENTITY_ALIAS, selfSigned(identityKeys, "idp"));
    try (OutputStream out = Files.newOutputStream(keyStoreFile)) {
      keyStore.store(out, PASSWORD.toCharArray());
    }

    Path configurationFile = directory.resolve("picketlink-sp.xml");
    Files.writeString(configurationFile,
                      configuration(keyStoreFile, true, AUTHENTICATION_HANDLER, VALIDATION_HANDLER, RECORDING_HANDLER),
                      StandardCharsets.UTF_8);
    return new SamlResponseFixture(identityKeys, untrustedKeys, configurationFile, keyStoreFile);
  }

  /**
   * @return the path of the generated service provider configuration, whose
   *         handler chain verifies the signature of the responses
   */
  public String configurationFile() {
    return configurationFile.toString();
  }

  /**
   * Writes another service provider configuration, that uses the same key
   * store as {@link #configurationFile()}.
   *
   * @param supportsSignatures true if the service provider supports signatures
   * @param handlers the class names of the handlers, in the order of the
   *          configuration
   * @return the path of the generated service provider configuration
   * @throws IOException when the file cannot be written
   */
  public String configurationFile(boolean supportsSignatures, String... handlers) throws IOException {
    Path file = configurationFile.resolveSibling("picketlink-sp-" + (++configurations) + ".xml");
    Files.writeString(file, configuration(keyStoreFile, supportsSignatures, handlers), StandardCharsets.UTF_8);
    return file.toString();
  }

  /**
   * Writes a service provider configuration that lists no handler, so that the
   * handlers come from the handlers file of the web application, which
   * {@link #handlersFile(String...)} builds.
   *
   * @param supportsSignatures true if the service provider supports signatures
   * @return the path of the generated service provider configuration
   * @throws IOException when the file cannot be written
   */
  public String configurationFileWithoutHandlers(boolean supportsSignatures) throws IOException {
    Path file = configurationFile.resolveSibling("picketlink-sp-" + (++configurations) + ".xml");
    Files.writeString(file, configuration(keyStoreFile, supportsSignatures, (String[]) null), StandardCharsets.UTF_8);
    return file.toString();
  }

  /**
   * @param handlers the class names of the handlers, in the order of the file
   * @return the content of a handlers file of a web application
   */
  public static String handlersFile(String... handlers) {
    return handlers(handlers);
  }

  /**
   * @return a response of the SAML 1.1 protocol
   */
  public static String saml11Response() {
    return "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:1.0:protocol\" "
        + "ResponseID=\"_response1\" MajorVersion=\"1\" MinorVersion=\"1\" IssueInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:1.0:assertion\" AssertionID=\"_assertion1\" "
        + "MajorVersion=\"1\" MinorVersion=\"1\" Issuer=\"idp\" IssueInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:AuthenticationStatement AuthenticationMethod=\"urn:oasis:names:tc:SAML:1.0:am:password\" "
        + "AuthenticationInstant=\"2026-01-01T00:00:00Z\">"
        + "<saml:Subject><saml:NameIdentifier>" + USER + "</saml:NameIdentifier></saml:Subject>"
        + "</saml:AuthenticationStatement>"
        + "</saml:Assertion></samlp:Response>";
  }

  /**
   * @return a response of the identity provider that carries no signature
   */
  public String unsignedResponse() {
    String now = Instant.now().toString();
    return "<samlp:Response xmlns:samlp=\"" + SAML_PROTOCOL + "\" xmlns:saml=\"" + SAML_ASSERTION + "\" "
        + "ID=\"_response1\" Version=\"2.0\" IssueInstant=\"" + now + "\" Destination=\"" + SERVICE_URL + "\">"
        + "<saml:Issuer>idp</saml:Issuer>"
        + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
        + "<saml:Assertion ID=\"_assertion1\" Version=\"2.0\" IssueInstant=\"" + now + "\">"
        + "<saml:Issuer>idp</saml:Issuer>"
        + "<saml:Subject><saml:NameID>" + USER + "</saml:NameID></saml:Subject>"
        + "<saml:Conditions NotBefore=\"" + Instant.now().minusSeconds(300) + "\" NotOnOrAfter=\""
        + Instant.now().plusSeconds(300) + "\">"
        + "<saml:AudienceRestriction><saml:Audience>" + SERVICE_URL + "</saml:Audience></saml:AudienceRestriction>"
        + "</saml:Conditions>"
        + "<saml:AuthnStatement AuthnInstant=\"" + now + "\"><saml:AuthnContext><saml:AuthnContextClassRef>"
        + "urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext>"
        + "</saml:AuthnStatement></saml:Assertion></samlp:Response>";
  }

  /**
   * @return the response of the identity provider, signed with the key that
   *         the service provider trusts
   * @throws Exception when the response cannot be signed
   */
  public String signedResponse() throws Exception {
    return sign(unsignedResponse(), identityKeys);
  }

  /**
   * @return the response of the identity provider, signed with a key that the
   *         service provider does not trust
   * @throws Exception when the response cannot be signed
   */
  public String responseSignedWithUntrustedKey() throws Exception {
    return sign(unsignedResponse(), untrustedKeys);
  }

  /**
   * @return a logout request of the identity provider, signed with the key
   *         that the service provider trusts
   * @throws Exception when the request cannot be signed
   */
  public String signedLogoutRequest() throws Exception {
    return sign(logoutRequest(), identityKeys);
  }

  /**
   * @return a logout response of the identity provider, signed with the key
   *         that the service provider trusts
   * @throws Exception when the response cannot be signed
   */
  public String signedLogoutResponse() throws Exception {
    return sign(logoutResponse(), identityKeys);
  }

  /**
   * @return a logout request of the identity provider that carries no
   *         signature
   */
  public String unsignedLogoutRequest() {
    return logoutRequest();
  }

  /**
   * @return an authentication request, which carries no signature
   */
  public String unsignedAuthenticationRequest() {
    return "<samlp:AuthnRequest xmlns:samlp=\"" + SAML_PROTOCOL + "\" xmlns:saml=\"" + SAML_ASSERTION + "\" "
        + "ID=\"_authn1\" Version=\"2.0\" IssueInstant=\"" + Instant.now() + "\">"
        + "<saml:Issuer>idp</saml:Issuer></samlp:AuthnRequest>";
  }

  /**
   * @param xml a SAML request
   * @return the query string of a request of the redirect binding, with the
   *         signature in the query string (parameters SAMLRequest, SigAlg and
   *         Signature), made with the key that the service provider trusts
   * @throws Exception when the query string cannot be signed
   */
  public String signedRedirectQuery(String xml) throws Exception {
    return redirectQuery(xml, identityKeys);
  }

  /**
   * @param xml a SAML request
   * @param relayState the relay state, signed with the request
   * @return the query string of a request of the redirect binding, with the
   *         relay state and the signature in the query string, made with the key
   *         that the service provider trusts
   * @throws Exception when the query string cannot be signed
   */
  public String signedRedirectQuery(String xml, String relayState) throws Exception {
    String urlEncodedRequest = URLEncoder.encode(redirectBinding(xml), StandardCharsets.UTF_8);
    String urlEncodedRelayState = URLEncoder.encode(relayState, StandardCharsets.UTF_8);
    return RedirectBindingSignatureUtil.getSAMLRequestURLWithSignature(urlEncodedRequest,
                                                                       urlEncodedRelayState,
                                                                       identityKeys.getPrivate());
  }

  /**
   * @param xml a SAML request
   * @return the query string of a request of the redirect binding, with the
   *         signature in the query string, made with a key that the service
   *         provider does not trust
   * @throws Exception when the query string cannot be signed
   */
  public String redirectQuerySignedWithUntrustedKey(String xml) throws Exception {
    return redirectQuery(xml, untrustedKeys);
  }

  /**
   * @param xml a SAML response
   * @return the query string of a response of the redirect binding, with the
   *         signature in the query string, made with the key that the service
   *         provider trusts
   * @throws Exception when the query string cannot be signed
   */
  public String signedRedirectResponseQuery(String xml) throws Exception {
    String urlEncodedResponse = URLEncoder.encode(redirectBinding(xml), StandardCharsets.UTF_8);
    return RedirectBindingSignatureUtil.getSAMLResponseURLWithSignature(urlEncodedResponse, null, identityKeys.getPrivate());
  }

  /**
   * @param name the name of a parameter
   * @param value the value of the parameter
   * @return the parameter as a query string carries it, its value encoded
   */
  public static String queryParameter(String name, String value) {
    return name + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  /**
   * @param messageName the name of the parameter that carries the message
   * @param message the value of the parameter
   * @return the parameters that a container reports for a message of the
   *         redirect binding that carries its signature: the message, the
   *         signature algorithm and the signature, whose values are not read
   */
  public static Map<String, String[]> redirectParameters(String messageName, String message) {
    Map<String, String[]> parameters = new HashMap<>();
    parameters.put(messageName, new String[] { message });
    parameters.put(GeneralConstants.SAML_SIG_ALG_REQUEST_KEY, new String[] { "" });
    parameters.put(GeneralConstants.SAML_SIGNATURE_REQUEST_KEY, new String[] { "" });
    return parameters;
  }

  /**
   * Makes a request report its method, its query string and its parameters, the
   * ones of the query string and of the body together, the way a container
   * does.
   *
   * @param request a mock of a request
   * @param method the HTTP method
   * @param queryString the raw query string
   * @param parameters the values of the parameters by name
   */
  public static void receive(HttpServletRequest request, String method, String queryString, Map<String, String[]> parameters) {
    when(request.getMethod()).thenReturn(method);
    when(request.getQueryString()).thenReturn(queryString);
    when(request.getParameterMap()).thenReturn(parameters);
    for (Map.Entry<String, String[]> parameter : parameters.entrySet()) {
      String[] values = parameter.getValue();
      when(request.getParameterValues(parameter.getKey())).thenReturn(values);
      when(request.getParameter(parameter.getKey())).thenReturn(values.length == 0 ? null : values[0]);
    }
  }

  private static String redirectQuery(String xml, KeyPair keys) throws Exception {
    String urlEncodedRequest = URLEncoder.encode(redirectBinding(xml), StandardCharsets.UTF_8);
    return RedirectBindingSignatureUtil.getSAMLRequestURLWithSignature(urlEncodedRequest, null, keys.getPrivate());
  }

  private static String logoutRequest() {
    return "<samlp:LogoutRequest xmlns:samlp=\"" + SAML_PROTOCOL + "\" xmlns:saml=\"" + SAML_ASSERTION + "\" "
        + "ID=\"_logout1\" Version=\"2.0\" IssueInstant=\"" + Instant.now() + "\">"
        + "<saml:Issuer>idp</saml:Issuer><saml:NameID>" + USER + "</saml:NameID></samlp:LogoutRequest>";
  }

  private static String logoutResponse() {
    return "<samlp:LogoutResponse xmlns:samlp=\"" + SAML_PROTOCOL + "\" xmlns:saml=\"" + SAML_ASSERTION + "\" "
        + "ID=\"_logoutresponse1\" Version=\"2.0\" IssueInstant=\"" + Instant.now() + "\" Destination=\""
        + SERVICE_URL + "\"><saml:Issuer>idp</saml:Issuer>"
        + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
        + "</samlp:LogoutResponse>";
  }

  /**
   * @param xml a SAML message
   * @return the message as the redirect binding carries it: deflated, then
   *         encoded in base 64
   * @throws IOException when the message cannot be deflated
   */
  public static String redirectBinding(String xml) throws IOException {
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    try (DeflaterOutputStream deflater = new DeflaterOutputStream(bytes, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
      deflater.write(xml.getBytes(StandardCharsets.UTF_8));
    }
    return Base64.getEncoder().encodeToString(bytes.toByteArray());
  }

  /**
   * @param xml a SAML message
   * @return the message as the POST binding carries it: encoded in base 64
   */
  public static String postBinding(String xml) {
    return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
  }

  private static String sign(String xml, KeyPair keys) throws Exception {
    Document document = DocumentUtil.getDocument(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    SAML2Signature signature = new SAML2Signature();
    signature.setSignatureMethod(SignatureMethod.RSA_SHA256);
    signature.setDigestMethod(DigestMethod.SHA256);
    signature.signSAMLDocument(document, keys);
    return DocumentUtil.getDocumentAsString(document);
  }

  private static String handlers(String... handlers) {
    StringBuilder handlerList = new StringBuilder();
    for (String handler : handlers) {
      handlerList.append("<Handler class=\"").append(handler).append("\"/>");
    }
    return "<Handlers xmlns=\"urn:picketlink:identity-federation:handler:config:2.1\">" + handlerList + "</Handlers>";
  }

  private static String configuration(Path keyStoreFile, boolean supportsSignatures, String... handlers) {
    return "<PicketLink xmlns=\"urn:picketlink:identity-federation:config:2.1\">"
        + "<PicketLinkSP xmlns=\"urn:picketlink:identity-federation:config:1.0\" ServerEnvironment=\"tomcat\" "
        + "BindingType=\"POST\" SupportsSignatures=\"" + supportsSignatures + "\" LogOutPage=\"/\">"
        + "<IdentityURL>" + SERVICE_URL + "</IdentityURL>"
        + "<ServiceURL>" + SERVICE_URL + "</ServiceURL>"
        + "<KeyProvider ClassName=\"org.picketlink.identity.federation.core.impl.KeyStoreKeyManager\">"
        + "<Auth Key=\"KeyStoreURL\" Value=\"" + escape(keyStoreFile.toAbsolutePath().toString()) + "\"/>"
        + "<Auth Key=\"KeyStorePass\" Value=\"" + PASSWORD + "\"/>"
        + "<Auth Key=\"SigningKeyPass\" Value=\"" + PASSWORD + "\"/>"
        + "<Auth Key=\"SigningKeyAlias\" Value=\"" + SERVICE_ALIAS + "\"/>"
        + "<ValidatingAlias Key=\"localhost\" Value=\"" + IDENTITY_ALIAS + "\"/>"
        + "</KeyProvider></PicketLinkSP>"
        + (handlers == null ? "" : handlers(handlers))
        + "</PicketLink>";
  }

  private static String escape(String value) {
    return value.replace("&", "&amp;").replace("<", "&lt;").replace("\"", "&quot;");
  }

  /**
   * Builds a self-signed certificate of a key pair. The JDK has no public API
   * for it, so the DER encoding of an X.509 version 3 certificate without
   * extensions, signed with SHA-256 and RSA, is written here.
   */
  private static X509Certificate selfSigned(KeyPair keys, String commonName) throws GeneralSecurityException, IOException {
    byte[] algorithm = der(0x30, der(0x06, hex("2a864886f70d01010b")), der(0x05));
    byte[] name = der(0x30, der(0x31, der(0x30, der(0x06, hex("550403")), der(0x0c, commonName.getBytes(StandardCharsets.UTF_8)))));
    DateTimeFormatter format = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);
    Instant now = Instant.now();
    byte[] validity = der(0x30,
                          der(0x17, format.format(now.minusSeconds(86400)).getBytes(StandardCharsets.US_ASCII)),
                          der(0x17, format.format(now.plusSeconds(86400)).getBytes(StandardCharsets.US_ASCII)));
    byte[] tbsCertificate = der(0x30,
                                der(0xa0, der(0x02, new byte[] { 2 })),
                                der(0x02, BigInteger.ONE.toByteArray()),
                                algorithm,
                                name,
                                validity,
                                name,
                                keys.getPublic().getEncoded());
    Signature signature = Signature.getInstance("SHA256withRSA");
    signature.initSign(keys.getPrivate());
    signature.update(tbsCertificate);
    byte[] signatureValue = signature.sign();
    byte[] bitString = new byte[signatureValue.length + 1];
    System.arraycopy(signatureValue, 0, bitString, 1, signatureValue.length);
    byte[] certificate = der(0x30, tbsCertificate, algorithm, der(0x03, bitString));
    return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(certificate));
  }

  private static byte[] hex(String value) {
    return HexFormat.of().parseHex(value);
  }

  private static byte[] der(int tag, byte[]... parts) throws IOException {
    ByteArrayOutputStream content = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      content.write(part);
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    int length = content.size();
    if (length < 0x80) {
      out.write(length);
    } else if (length < 0x100) {
      out.write(0x81);
      out.write(length);
    } else {
      out.write(0x82);
      out.write(length >> 8);
      out.write(length & 0xff);
    }
    content.writeTo(out);
    return out.toByteArray();
  }

  /**
   * A handler that records the type of each SAML message that reaches it: a
   * test places it in the chain, before or after the signature validation
   * handler.
   */
  public static class RecordingHandler extends BaseSAML2Handler {

    private static final List<String> HANDLED = new CopyOnWriteArrayList<>();

    public static List<String> handled() {
      return new ArrayList<>(HANDLED);
    }

    public static void clear() {
      HANDLED.clear();
    }

    @Override
    public void handleRequestType(SAML2HandlerRequest request, SAML2HandlerResponse response) {
      HANDLED.add(request.getSAML2Object().getClass().getSimpleName());
    }

    @Override
    public void handleStatusResponseType(SAML2HandlerRequest request, SAML2HandlerResponse response) {
      HANDLED.add(request.getSAML2Object().getClass().getSimpleName());
    }
  }

}
