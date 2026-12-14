package com.roombookingmanagementsystem;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import com.roombookingmanagementsystem.model.Role;
import com.roombookingmanagementsystem.security.JwtService;

class JwtServiceTest {

    private static final String SECRET = "unit-test-secret-unit-test-secret-1234567890";

    @Test
    void validTokenReturnsSubject() {
        JwtService service = new JwtService(SECRET, 60_000);
        String token = service.generateToken("john@example.com", Role.USER);
        assertEquals("john@example.com", service.extractValidEmail(token).orElseThrow());
    }

    @Test
    void expiredTokenIsRejected() {
        JwtService service = new JwtService(SECRET, -1_000);
        String token = service.generateToken("john@example.com", Role.USER);
        assertTrue(service.extractValidEmail(token).isEmpty());
    }

    @Test
    void tamperedTokenIsRejected() {
        JwtService service = new JwtService(SECRET, 60_000);
        String token = service.generateToken("john@example.com", Role.ADMIN);
        String tampered = token.substring(0, token.length() - 2) + (token.endsWith("AA") ? "BB" : "AA");
        assertTrue(service.extractValidEmail(tampered).isEmpty());
    }

    @Test
    void tokenSignedWithDifferentSecretIsRejected() {
        JwtService other = new JwtService("another-secret-another-secret-1234567890", 60_000);
        JwtService service = new JwtService(SECRET, 60_000);
        assertTrue(service.extractValidEmail(other.generateToken("a@b.com", Role.USER)).isEmpty());
    }

    @Test
    void garbageTokenIsRejected() {
        JwtService service = new JwtService(SECRET, 60_000);
        assertTrue(service.extractValidEmail("not-a-jwt").isEmpty());
        assertTrue(service.extractValidEmail("").isEmpty());
    }

    @Test
    void shortSecretFailsFast() {
        assertThrows(IllegalStateException.class, () -> new JwtService("short", 60_000));
    }
}
