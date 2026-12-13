package org.phoenix13.auth25.Services;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.phoenix13.auth25.dtos.LoginResponseDTO;
import org.phoenix13.auth25.exceptions.InvalidCredentialException;
import org.phoenix13.auth25.exceptions.UserExistException;
import org.phoenix13.auth25.models.Session;
import org.phoenix13.auth25.models.SessionStatus;
import org.phoenix13.auth25.models.User;
import org.phoenix13.auth25.repositories.SessionRepository;
import org.phoenix13.auth25.repositories.UserRepository;
import org.mockito.ArgumentCaptor;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthServiceImplTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");

    private UserRepository userRepository;
    private SessionRepository sessionRepository;
    private final PasswordEncoder encoder = new BCryptPasswordEncoder();
    private AuthServiceImpl service;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        sessionRepository = mock(SessionRepository.class);
        service = new AuthServiceImpl(userRepository, sessionRepository, encoder,
                Clock.fixed(NOW, ZoneOffset.UTC), 24);
        when(userRepository.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(sessionRepository.save(any(Session.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void signupHashesPassword() {
        when(userRepository.findByEmail("a@x.com")).thenReturn(Optional.empty());

        User user = service.signup("a@x.com", "password123");

        assertThat(user.getPassword()).isNotEqualTo("password123");
        assertThat(encoder.matches("password123", user.getPassword())).isTrue();
        assertThat(user.getRoles()).isNotNull();
    }

    @Test
    void signupRejectsExistingEmail() {
        when(userRepository.findByEmail("a@x.com")).thenReturn(Optional.of(user("a@x.com", "password123")));

        assertThatThrownBy(() -> service.signup("a@x.com", "password123"))
                .isInstanceOf(UserExistException.class);
    }

    @Test
    void loginCreatesActiveSessionThatExpires() {
        when(userRepository.findByEmail("a@x.com")).thenReturn(Optional.of(user("a@x.com", "password123")));

        String token = service.login("a@x.com", "password123");

        ArgumentCaptor<Session> saved = ArgumentCaptor.forClass(Session.class);
        verify(sessionRepository).save(saved.capture());
        assertThat(saved.getValue().getToken()).isEqualTo(token);
        assertThat(saved.getValue().getStatus()).isEqualTo(SessionStatus.ACTIVE);
        assertThat(saved.getValue().getExpiresAt()).isEqualTo(NOW.plusSeconds(24 * 3600));
    }

    @Test
    void wrongPasswordAndUnknownEmailGiveSameError() {
        when(userRepository.findByEmail("a@x.com")).thenReturn(Optional.of(user("a@x.com", "password123")));
        when(userRepository.findByEmail("nobody@x.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login("a@x.com", "wrong-password"))
                .isInstanceOf(InvalidCredentialException.class)
                .hasMessage("Invalid email or password");
        assertThatThrownBy(() -> service.login("nobody@x.com", "password123"))
                .isInstanceOf(InvalidCredentialException.class)
                .hasMessage("Invalid email or password");
        verify(sessionRepository, never()).save(any());
    }

    @Test
    void validateRejectsAndMarksExpiredSession() {
        Session session = session(NOW.minusSeconds(1));
        when(sessionRepository.findByTokenAndUser_Id("t1", 1L)).thenReturn(Optional.of(session));

        Optional<LoginResponseDTO> result = service.validate("t1", 1L);

        assertThat(result).isEmpty();
        assertThat(session.getStatus()).isEqualTo(SessionStatus.EXPIRED);
    }

    @Test
    void validateAcceptsActiveSession() {
        when(sessionRepository.findByTokenAndUser_Id("t1", 1L)).thenReturn(Optional.of(session(NOW.plusSeconds(60))));

        assertThat(service.validate("t1", 1L)).isPresent();
    }

    @Test
    void logoutOfUnknownSessionReturnsFalse() {
        when(sessionRepository.findByTokenAndUser_Id("t1", 1L)).thenReturn(Optional.empty());

        assertThat(service.logout("t1", 1L)).isFalse();
    }

    private User user(String email, String rawPassword) {
        User user = new User();
        user.setId(1L);
        user.setEmail(email);
        user.setPassword(encoder.encode(rawPassword));
        return user;
    }

    private Session session(Instant expiresAt) {
        Session session = new Session();
        session.setToken("t1");
        session.setUser(user("a@x.com", "password123"));
        session.setStatus(SessionStatus.ACTIVE);
        session.setExpiresAt(expiresAt);
        return session;
    }
}
