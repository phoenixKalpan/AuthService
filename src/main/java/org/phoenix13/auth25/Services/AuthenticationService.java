package org.phoenix13.auth25.Services;

import org.phoenix13.auth25.dtos.LoginResponseDTO;
import org.phoenix13.auth25.models.User;

import java.util.Optional;

public interface AuthenticationService {
    User signup(String email, String password);

    String login(String email, String password);

    /** @return true if an active session was found and logged out */
    boolean logout(String token, Long userId);

    Optional<LoginResponseDTO> validate(String token, Long userId);
}
