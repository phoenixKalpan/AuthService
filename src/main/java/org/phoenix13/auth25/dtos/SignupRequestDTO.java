package org.phoenix13.auth25.dtos;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class SignupRequestDTO {
    @NotBlank
    @Email
    private String email;
    @NotBlank
    @Size(min = 8, message = "must be at least 8 characters")
    private String password;
}
