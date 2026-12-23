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
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import org.picketlink.config.federation.handler.Handler;
import org.picketlink.config.federation.handler.Handlers;
import org.picketlink.identity.federation.core.saml.v2.interfaces.SAML2Handler;
import org.picketlink.identity.federation.web.handlers.saml2.SAML2SignatureValidationHandler;

/**
 * Orders the handlers of the service provider so that the signature validation
 * handlers, whatever their position in the configuration, run before the
 * other handlers of the chain. The other handlers keep their relative order,
 * and so do the validation handlers.
 */
public final class SAMLHandlerChainOrder {

  private SAMLHandlerChainOrder() {
    // Utility class
  }

  /**
   * @param handlers the handler instances, in the order of the configuration
   * @return the handlers with the signature validation handlers, subclasses
   *         included, first
   */
  public static Set<SAML2Handler> signatureValidationFirst(Collection<SAML2Handler> handlers) {
    Set<SAML2Handler> ordered = new LinkedHashSet<>();
    handlers.stream().filter(SAML2SignatureValidationHandler.class::isInstance).forEach(ordered::add);
    handlers.stream().filter(handler -> !(handler instanceof SAML2SignatureValidationHandler)).forEach(ordered::add);
    return ordered;
  }

  /**
   * @param handlers the handlers of a service provider configuration, as they
   *          are read from it, or null
   * @return the same handlers, if no signature validation handler is
   *         configured, else a copy of the configuration with the signature
   *         validation handlers, subclasses included, first
   */
  public static Handlers signatureValidationFirst(Handlers handlers) {
    if (handlers == null) {
      return null;
    }
    List<Handler> validation = new ArrayList<>();
    List<Handler> others = new ArrayList<>();
    for (Handler handler : handlers.getHandler()) {
      (isSignatureValidation(handler) ? validation : others).add(handler);
    }
    if (validation.isEmpty()) {
      return handlers;
    }
    Handlers ordered = new Handlers();
    ordered.setHandlerChainClass(handlers.getHandlerChainClass());
    ordered.setLocking(handlers.isLocking());
    validation.forEach(ordered::add);
    others.forEach(ordered::add);
    return ordered;
  }

  private static boolean isSignatureValidation(Handler handler) {
    Class<?> type = handler.getType();
    if (type == null) {
      type = loadClass(handler.getClazz());
    }
    return type != null && SAML2SignatureValidationHandler.class.isAssignableFrom(type);
  }

  private static Class<?> loadClass(String name) {
    if (name == null) {
      return null;
    }
    ClassLoader contextLoader = Thread.currentThread().getContextClassLoader();
    for (ClassLoader loader : new ClassLoader[] { contextLoader, SAMLHandlerChainOrder.class.getClassLoader() }) {
      if (loader != null) {
        try {
          return Class.forName(name, false, loader);
        } catch (ClassNotFoundException | LinkageError e) {
          // Try the next class loader
        }
      }
    }
    return null;
  }

}
