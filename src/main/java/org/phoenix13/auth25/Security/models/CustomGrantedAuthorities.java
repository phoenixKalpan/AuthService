package org.phoenix13.auth25.Security.models;

import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import lombok.NoArgsConstructor;
import org.phoenix13.auth25.models.Role;
import org.springframework.security.core.GrantedAuthority;
@JsonDeserialize
@NoArgsConstructor
public class CustomGrantedAuthorities implements GrantedAuthority {
    private String authority;
    public CustomGrantedAuthorities(Role role) {
        this.authority = role.getRoleName();
    }
    @Override
    public String getAuthority() {
        return this.authority;
    }
}
