package org.phoenix13.auth25.dtos;

// Never return the password (or its hash) in a response.
public record SignupResponseDTO(long id, String email) {
}
