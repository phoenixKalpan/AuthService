package org.phoenix13.auth25.dtos;

public record ValidateTokenRequestDTO(String token, Long userId) {
}
