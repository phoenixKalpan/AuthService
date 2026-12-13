package org.phoenix13.auth25.Services;

import org.phoenix13.auth25.dtos.LoginResponseDTO;
import org.phoenix13.auth25.exceptions.InvalidCredentialException;
import org.phoenix13.auth25.exceptions.UserExistException;
import org.phoenix13.auth25.models.Session;
import org.phoenix13.auth25.models.SessionStatus;
import org.phoenix13.auth25.models.User;
import org.phoenix13.auth25.repositories.SessionRepository;
import org.phoenix13.auth25.repositories.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
public class AuthServiceImpl implements AuthenticationService {

    private final UserRepository userRepository;
    private final SessionRepository sessionRepository;
    private final PasswordEncoder passwordEncoder;
    private final Clock clock;
    private final Duration sessionValidity;

    public AuthServiceImpl(UserRepository userRepository,
                           SessionRepository sessionRepository,
                           PasswordEncoder passwordEncoder,
                           Clock clock,
                           @Value("${auth.session.validity-hours:24}") long sessionValidityHours) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.passwordEncoder = passwordEncoder;
        this.clock = clock;
        this.sessionValidity = Duration.ofHours(sessionValidityHours);
    }

    @Override
    @Transactional
    public User signup(String email, String password) {
        if (userRepository.findByEmail(email).isPresent()) {
            throw new UserExistException("User already exists");
        }
        User newUser = new User();
        newUser.setEmail(email);
        newUser.setPassword(passwordEncoder.encode(password));
        return userRepository.save(newUser);
    }

    @Override
    @Transactional
    public String login(String email, String password) {
        // Same error for unknown email and wrong password, so callers can't discover which emails exist.
        User user = userRepository.findByEmail(email)
                .filter(u -> passwordEncoder.matches(password, u.getPassword()))
                .orElseThrow(() -> new InvalidCredentialException("Invalid email or password"));

        Session session = new Session();
        session.setToken(UUID.randomUUID().toString());
        session.setStatus(SessionStatus.ACTIVE);
        session.setUser(user);
        session.setExpiresAt(clock.instant().plus(sessionValidity));
        sessionRepository.save(session);
        return session.getToken();
    }

    @Override
    @Transactional
    public boolean logout(String token, Long userId) {
        Optional<Session> found = sessionRepository.findByTokenAndUser_Id(token, userId);
        if (found.isEmpty() || found.get().getStatus() != SessionStatus.ACTIVE) {
            return false;
        }
        Session session = found.get();
        session.setStatus(SessionStatus.LOGGED_OUT);
        sessionRepository.save(session);
        return true;
    }

    @Override
    @Transactional
    public Optional<LoginResponseDTO> validate(String token, Long userId) {
        Optional<Session> found = sessionRepository.findByTokenAndUser_Id(token, userId);
        if (found.isEmpty() || found.get().getStatus() != SessionStatus.ACTIVE) {
            return Optional.empty();
        }
        Session session = found.get();
        Instant now = clock.instant();
        if (!session.getExpiresAt().isAfter(now)) {
            session.setStatus(SessionStatus.EXPIRED);
            sessionRepository.save(session);
            return Optional.empty();
        }
        LoginResponseDTO response = new LoginResponseDTO();
        response.setToken(session.getToken());
        response.setEmail(session.getUser().getEmail());
        return Optional.of(response);
    }
}
