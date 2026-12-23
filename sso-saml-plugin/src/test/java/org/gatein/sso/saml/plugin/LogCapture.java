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

import java.util.List;
import java.util.function.Predicate;

import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

/**
 * Collects what a class logs through the kernel logger (ExoLogger), at debug
 * level and above, while a test runs.
 */
public class LogCapture {

  private final Logger                      logger;

  private final ListAppender<ILoggingEvent> appender = new ListAppender<>();

  private Level                             previousLevel;

  /**
   * @param source the class that logs
   */
  public LogCapture(Class<?> source) {
    this.logger = (Logger) LoggerFactory.getLogger(source);
  }

  /**
   * Starts to collect the messages
   */
  public void start() {
    previousLevel = logger.getLevel();
    logger.setLevel(Level.DEBUG);
    appender.list.clear();
    appender.start();
    logger.addAppender(appender);
  }

  /**
   * Stops to collect the messages and restores the level of the logger
   */
  public void stop() {
    logger.detachAppender(appender);
    appender.stop();
    logger.setLevel(previousLevel);
  }

  /**
   * @return the messages logged at error level
   */
  public List<String> errors() {
    return messages(event -> event.getLevel().isGreaterOrEqual(Level.ERROR));
  }

  /**
   * @return the messages logged at warning level
   */
  public List<String> warnings() {
    return messages(event -> event.getLevel() == Level.WARN);
  }

  /**
   * @return the messages logged at debug level
   */
  public List<String> debugs() {
    return messages(event -> event.getLevel() == Level.DEBUG);
  }

  private List<String> messages(Predicate<ILoggingEvent> filter) {
    return appender.list.stream().filter(filter).map(ILoggingEvent::getFormattedMessage).toList();
  }

}
