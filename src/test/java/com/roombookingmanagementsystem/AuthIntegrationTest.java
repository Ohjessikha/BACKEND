package com.roombookingmanagementsystem;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import com.roombookingmanagementsystem.model.Role;
import com.roombookingmanagementsystem.model.User;
import com.roombookingmanagementsystem.repository.UserRepository;
import com.roombookingmanagementsystem.security.JwtService;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthIntegrationTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    private User user(String email, String rawPassword, Role role) {
        User u = new User();
        u.setId("id-1");
        u.setName("John Doe");
        u.setEmail(email);
        u.setPassword(passwordEncoder.encode(rawPassword));
        u.setRole(role);
        u.setCreatedAt(Instant.now());
        return u;
    }

    private String bearer(String email, Role role) {
        return "Bearer " + jwtService.generateToken(email, role);
    }

    // ---------- register ----------

    @Test
    void registerCreatesUserWithHashedPasswordAndUserRole() throws Exception {
        when(userRepository.existsByEmail("john@example.com")).thenReturn(false);
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId("id-1");
            return u;
        });

        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name":"John Doe","email":"John@Example.com","password":"Passw0rd123","role":"ADMIN"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value("id-1"))
                .andExpect(jsonPath("$.email").value("john@example.com"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist());

        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(captor.capture());
        assertThat(captor.getValue().getPassword()).startsWith("$2").isNotEqualTo("Passw0rd123");
        assertThat(captor.getValue().getRole()).isEqualTo(Role.USER);
    }

    @Test
    void registerDuplicateEmailReturns409() throws Exception {
        when(userRepository.existsByEmail("john@example.com")).thenReturn(true);

        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"John Doe\",\"email\":\"john@example.com\",\"password\":\"Passw0rd123\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409));
        verify(userRepository, never()).save(any(User.class));
    }

    @Test
    void registerInvalidInputReturns400WithFieldErrors() throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"\",\"email\":\"not-an-email\",\"password\":\"short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.name").exists())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void registerMalformedJsonReturns400() throws Exception {
        mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{not json"))
                .andExpect(status().isBadRequest());
    }

    // ---------- login ----------

    @Test
    void loginSuccessReturnsJwtThatWorksOnMe() throws Exception {
        User u = user("john@example.com", "Passw0rd123", Role.USER);
        when(userRepository.findByEmail("john@example.com")).thenReturn(Optional.of(u));

        String body = mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"John@example.com\",\"password\":\"Passw0rd123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.user.email").value("john@example.com"))
                .andExpect(jsonPath("$.user.password").doesNotExist())
                .andReturn().getResponse().getContentAsString();

        String token = new com.fasterxml.jackson.databind.ObjectMapper().readTree(body).get("accessToken").asText();
        mvc.perform(get("/api/users/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("john@example.com"));
    }

    @Test
    void loginWrongPasswordReturns401() throws Exception {
        when(userRepository.findByEmail("john@example.com"))
                .thenReturn(Optional.of(user("john@example.com", "Passw0rd123", Role.USER)));

        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"john@example.com\",\"password\":\"WrongPass1\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid email or password"));
    }

    @Test
    void loginUnknownUserReturns401() throws Exception {
        when(userRepository.findByEmail("ghost@example.com")).thenReturn(Optional.empty());

        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"ghost@example.com\",\"password\":\"Passw0rd123\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void loginBlankFieldsReturns400() throws Exception {
        mvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"\",\"password\":\"\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    // ---------- GET /api/users/me ----------

    @Test
    void meWithoutTokenReturns401() throws Exception {
        mvc.perform(get("/api/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void meWithGarbageTokenReturns401() throws Exception {
        mvc.perform(get("/api/users/me").header(HttpHeaders.AUTHORIZATION, "Bearer garbage.token.value"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void meWithValidTokenReturnsProfile() throws Exception {
        when(userRepository.findByEmail("john@example.com"))
                .thenReturn(Optional.of(user("john@example.com", "Passw0rd123", Role.USER)));

        mvc.perform(get("/api/users/me").header(HttpHeaders.AUTHORIZATION, bearer("john@example.com", Role.USER)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("john@example.com"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void validTokenForDeletedUserReturns401() throws Exception {
        when(userRepository.findByEmail("gone@example.com")).thenReturn(Optional.empty());

        mvc.perform(get("/api/users/me").header(HttpHeaders.AUTHORIZATION, bearer("gone@example.com", Role.USER)))
                .andExpect(status().isUnauthorized());
    }

    // ---------- role-based authorization ----------

    @Test
    void adminPathsAreForbiddenForUserRole() throws Exception {
        when(userRepository.findByEmail("john@example.com"))
                .thenReturn(Optional.of(user("john@example.com", "Passw0rd123", Role.USER)));

        mvc.perform(get("/api/admin/anything").header(HttpHeaders.AUTHORIZATION, bearer("john@example.com", Role.USER)))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminPathsPassAuthorizationForAdminRole() throws Exception {
        when(userRepository.findByEmail("boss@example.com"))
                .thenReturn(Optional.of(user("boss@example.com", "Passw0rd123", Role.ADMIN)));

        // no admin controller exists yet, so an authorized ADMIN gets 404 (not 401/403)
        mvc.perform(get("/api/admin/anything").header(HttpHeaders.AUTHORIZATION, bearer("boss@example.com", Role.ADMIN)))
                .andExpect(status().isNotFound());
    }

    @Test
    void roleInTokenIsIgnoredInFavourOfDatabaseRole() throws Exception {
        // token claims ADMIN but the stored user is only USER
        when(userRepository.findByEmail("john@example.com"))
                .thenReturn(Optional.of(user("john@example.com", "Passw0rd123", Role.USER)));

        mvc.perform(get("/api/admin/anything").header(HttpHeaders.AUTHORIZATION, bearer("john@example.com", Role.ADMIN)))
                .andExpect(status().isForbidden());
    }

    // ---------- health ----------

    @Test
    void healthIsPublic() throws Exception {
        mvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }
}
