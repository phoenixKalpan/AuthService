package org.phoenix13.auth25.controller;

import jakarta.validation.Valid;
import org.phoenix13.auth25.Services.AuthenticationService;
import org.phoenix13.auth25.dtos.LoginResponseDTO;
import org.phoenix13.auth25.dtos.SignupRequestDTO;
import org.phoenix13.auth25.dtos.SignupResponseDTO;
import org.phoenix13.auth25.dtos.ValidateTokenRequestDTO;
import org.phoenix13.auth25.models.User;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationService authenticationService;

    public AuthController(AuthenticationService authenticationService) {
        this.authenticationService = authenticationService;
    }

    @PostMapping("/signup")
    public ResponseEntity<SignupResponseDTO> signUp(@Valid @RequestBody SignupRequestDTO request) {
        User user = authenticationService.signup(request.getEmail(), request.getPassword());
        return ResponseEntity.status(HttpStatus.CREATED).body(new SignupResponseDTO(user.getId(), user.getEmail()));
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@Valid @RequestBody SignupRequestDTO request) {
        String token = authenticationService.login(request.getEmail(), request.getPassword());
        LoginResponseDTO response = new LoginResponseDTO();
        response.setEmail(request.getEmail());
        response.setToken(token);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestBody ValidateTokenRequestDTO request) {
        boolean loggedOut = authenticationService.logout(request.token(), request.userId());
        return loggedOut ? ResponseEntity.noContent().build() : ResponseEntity.notFound().build();
    }

    @PostMapping("/validate")
    public ResponseEntity<LoginResponseDTO> validate(@RequestBody ValidateTokenRequestDTO request) {
        return authenticationService.validate(request.token(), request.userId())
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.status(HttpStatus.UNAUTHORIZED).build());
    }
}
