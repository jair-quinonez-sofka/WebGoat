/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.tracks;

import static org.mockito.Mockito.mock;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.webAppContextSetup;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebSecurityConfig;
import org.owasp.webgoat.container.events.ShellEvents;
import org.owasp.webgoat.container.session.Course;
import org.owasp.webgoat.container.users.UserService;
import org.owasp.webgoat.lessons.sqlinjection.introduction.SqlInjection;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

@SpringJUnitWebConfig(TrackExportSecurityTest.Config.class)
class TrackExportSecurityTest {

  private static final String VALID_REQUEST =
      """
      {"title":"Workshop","lessons":["SqlInjection"]}
      """;

  @Autowired private WebApplicationContext context;
  private MockMvc mvc;

  @BeforeEach
  void setUp() {
    mvc = webAppContextSetup(context).apply(springSecurity()).build();
  }

  @Test
  void anonymousRequestRequiresAuthentication() throws Exception {
    mvc.perform(
            post(TrackAdminController.URL_EXPORT)
                .header("X-Requested-With", "XMLHttpRequest")
                .contentType(MediaType.APPLICATION_JSON)
                .content(VALID_REQUEST))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void regularUserCannotExport() throws Exception {
    mvc.perform(
            post(TrackAdminController.URL_EXPORT)
                .with(user("student").authorities(() -> "WEBGOAT_USER"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(VALID_REQUEST))
        .andExpect(status().isForbidden());
  }

  @Test
  void unknownLessonIsRejected() throws Exception {
    mvc.perform(
            post(TrackAdminController.URL_EXPORT)
                .with(user("admin").authorities(() -> "WEBGOAT_ADMIN"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"title":"Workshop","lessons":["UnknownLesson"]}
                    """))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("unknown.lessons"));
  }

  @Test
  void invalidTrackErrorIsReportedToClient() throws Exception {
    mvc.perform(
            post(TrackAdminController.URL_EXPORT)
                .with(user("admin").authorities(() -> "WEBGOAT_ADMIN"))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"title":" ","lessons":["SqlInjection"]}
                    """))
        .andExpect(status().isBadRequest())
        .andExpect(jsonPath("$.error").value("title"));
  }

  @Test
  void administratorCanExportValidTrack() throws Exception {
    mvc.perform(
            post(TrackAdminController.URL_EXPORT)
                .with(user("admin").authorities(() -> "WEBGOAT_ADMIN"))
                .contentType(MediaType.APPLICATION_JSON)
                .content(VALID_REQUEST))
        .andExpect(status().isOk());
  }

  @Configuration
  @EnableWebMvc
  @EnableMethodSecurity
  @Import(WebSecurityConfig.class)
  static class Config {

    @Bean
    UserService userService() {
      return mock(UserService.class);
    }

    @Bean
    ShellEvents shellEvents() {
      return mock(ShellEvents.class);
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return mock(ClientRegistrationRepository.class);
    }

    @Bean
    Course course() {
      return new Course(List.of(new SqlInjection()));
    }

    @Bean
    TrackAdminController trackAdminController(Course course) {
      return new TrackAdminController(course, new Tracks(course));
    }
  }
}
