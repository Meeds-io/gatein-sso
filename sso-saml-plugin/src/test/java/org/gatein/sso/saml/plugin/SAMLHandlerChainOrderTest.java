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

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.gatein.sso.saml.plugin.SamlResponseFixture.RecordingHandler;
import org.picketlink.config.federation.handler.Handler;
import org.picketlink.config.federation.handler.Handlers;
import org.picketlink.identity.federation.core.saml.v2.interfaces.SAML2Handler;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2AuthenticationHandler;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureValidationHandler;

import junit.framework.TestCase;

/**
 * The order of the handlers of the service provider, for the instances that
 * the valves chain and for the descriptors that the logout filter reads.
 */
public class SAMLHandlerChainOrderTest extends TestCase {

  public void testValidationHandlersComeFirstInTheirOrderAndTheOthersKeepTheirs() {
    RecordingHandler first = new RecordingHandler();
    SAML2SignatureValidationHandler validation = new SAML2SignatureValidationHandler();
    SAML2AuthenticationHandler second = new SAML2AuthenticationHandler();
    SAML2SignatureValidationHandler otherValidation = new SAML2SignatureValidationHandler();
    RecordingHandler third = new RecordingHandler();

    Set<SAML2Handler> ordered = SAMLHandlerChainOrder.signatureValidationFirst(setOf(first,
                                                                                     validation,
                                                                                     second,
                                                                                     otherValidation,
                                                                                     third));

    assertEquals(List.of(validation, otherValidation, first, second, third), new ArrayList<>(ordered));
  }

  public void testSubclassOfValidationHandlerComesFirst() {
    RecordingHandler first = new RecordingHandler();
    CustomValidationHandler validation = new CustomValidationHandler();

    Set<SAML2Handler> ordered = SAMLHandlerChainOrder.signatureValidationFirst(setOf(first, validation));

    assertEquals(List.of(validation, first), new ArrayList<>(ordered));
  }

  public void testHandlersWithoutValidationHandlerKeepTheirOrder() {
    RecordingHandler first = new RecordingHandler();
    SAML2AuthenticationHandler second = new SAML2AuthenticationHandler();

    Set<SAML2Handler> ordered = SAMLHandlerChainOrder.signatureValidationFirst(setOf(first, second));

    assertEquals(List.of(first, second), new ArrayList<>(ordered));
  }

  public void testDescriptorsOfValidationHandlersComeFirstInTheirOrderAndTheOthersKeepTheirs() {
    Handlers handlers = handlers(SamlResponseFixture.RECORDING_HANDLER,
                                 SamlResponseFixture.VALIDATION_HANDLER,
                                 SamlResponseFixture.AUTHENTICATION_HANDLER,
                                 CustomValidationHandler.class.getName(),
                                 SamlResponseFixture.RECORDING_HANDLER);
    handlers.setHandlerChainClass("custom.Chain");
    handlers.setLocking(false);

    Handlers ordered = SAMLHandlerChainOrder.signatureValidationFirst(handlers);

    assertEquals(List.of(SamlResponseFixture.VALIDATION_HANDLER,
                         CustomValidationHandler.class.getName(),
                         SamlResponseFixture.RECORDING_HANDLER,
                         SamlResponseFixture.AUTHENTICATION_HANDLER,
                         SamlResponseFixture.RECORDING_HANDLER),
                 classesOf(ordered));
    assertEquals("custom.Chain", ordered.getHandlerChainClass());
    assertFalse(ordered.isLocking());
  }

  public void testDescriptorWithAClassOfValidationHandlerComesFirst() {
    Handlers handlers = handlers(SamlResponseFixture.RECORDING_HANDLER);
    Handler validation = new Handler();
    validation.setType(SAML2SignatureValidationHandler.class);
    handlers.add(validation);

    Handlers ordered = SAMLHandlerChainOrder.signatureValidationFirst(handlers);

    assertEquals(List.of(SamlResponseFixture.VALIDATION_HANDLER, SamlResponseFixture.RECORDING_HANDLER), classesOf(ordered));
  }

  public void testDescriptorsWithoutValidationHandlerAreUnchanged() {
    Handlers handlers = handlers(SamlResponseFixture.RECORDING_HANDLER, SamlResponseFixture.AUTHENTICATION_HANDLER);

    Handlers ordered = SAMLHandlerChainOrder.signatureValidationFirst(handlers);

    assertSame(handlers, ordered);
    assertEquals(List.of(SamlResponseFixture.RECORDING_HANDLER, SamlResponseFixture.AUTHENTICATION_HANDLER),
                 classesOf(ordered));
  }

  public void testDescriptorOfAnUnknownClassKeepsItsPlace() {
    Handlers handlers = handlers("unknown.Handler", SamlResponseFixture.VALIDATION_HANDLER, SamlResponseFixture.RECORDING_HANDLER);

    Handlers ordered = SAMLHandlerChainOrder.signatureValidationFirst(handlers);

    assertEquals(List.of(SamlResponseFixture.VALIDATION_HANDLER, "unknown.Handler", SamlResponseFixture.RECORDING_HANDLER),
                 classesOf(ordered));
  }

  public void testNoDescriptorsStayNone() {
    assertNull(SAMLHandlerChainOrder.signatureValidationFirst((Handlers) null));
  }

  private static Set<SAML2Handler> setOf(SAML2Handler... handlers) {
    return new LinkedHashSet<>(List.of(handlers));
  }

  private static Handlers handlers(String... classNames) {
    Handlers handlers = new Handlers();
    for (String className : classNames) {
      Handler handler = new Handler();
      handler.setClazz(className);
      handlers.add(handler);
    }
    return handlers;
  }

  private static List<String> classesOf(Handlers handlers) {
    return handlers.getHandler().stream().map(Handler::getClazz).toList();
  }

  /**
   * A handler that validates a signature, as a subclass of the PicketLink one
   */
  public static class CustomValidationHandler extends SAML2SignatureValidationHandler {
  }

}
