package org.phoenix13.auth25.Config;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.phoenix13.auth25.models.Role;
import org.phoenix13.auth25.models.User;
import org.phoenix13.auth25.repositories.RoleRepository;
import org.phoenix13.auth25.repositories.UserRepository;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class DevDataInitializerTest {

    private RegisteredClientRepository clients;
    private UserRepository users;
    private RoleRepository roles;
    private final PasswordEncoder encoder = new BCryptPasswordEncoder();

    @BeforeEach
    void setUp() {
        clients = mock(RegisteredClientRepository.class);
        users = mock(UserRepository.class);
        roles = mock(RoleRepository.class);
        when(users.save(any(User.class))).thenAnswer(inv -> inv.getArgument(0));
        when(roles.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
    }

    private DevDataInitializer initializer(String secret, String adminEmail, String adminPassword) {
        return new DevDataInitializer(clients, users, roles, encoder,
                "dev-client", secret, "https://oauth.pstmn.io/v1/callback", adminEmail, adminPassword);
    }

    @Test
    void registersClientWithHashedSecretWhenMissing() {
        when(clients.findByClientId("dev-client")).thenReturn(null);

        initializer("s3cret", "", "").registerClient();

        ArgumentCaptor<RegisteredClient> saved = ArgumentCaptor.forClass(RegisteredClient.class);
        verify(clients).save(saved.capture());
        RegisteredClient client = saved.getValue();
        assertThat(client.getClientId()).isEqualTo("dev-client");
        assertThat(client.getClientSecret()).isNotEqualTo("s3cret");
        assertThat(encoder.matches("s3cret", client.getClientSecret())).isTrue();
        assertThat(client.getAuthorizationGrantTypes()).contains(
                AuthorizationGrantType.AUTHORIZATION_CODE,
                AuthorizationGrantType.REFRESH_TOKEN,
                AuthorizationGrantType.CLIENT_CREDENTIALS);
        assertThat(client.getRedirectUris()).containsExactly("https://oauth.pstmn.io/v1/callback");
    }

    @Test
    void leavesExistingClientUnchanged() {
        RegisteredClient existing = mock(RegisteredClient.class);
        when(clients.findByClientId("dev-client")).thenReturn(existing);

        initializer("s3cret", "", "").registerClient();

        verify(clients, never()).save(any());
    }

    @Test
    void refusesToStartWithoutClientSecret() {
        assertThatThrownBy(() -> initializer("", "", "").registerClient())
                .isInstanceOf(IllegalStateException.class);
        verify(clients, never()).save(any());
    }

    @Test
    void createsAdminUserAndRoleWhenMissing() {
        when(users.findByEmail("admin@test.com")).thenReturn(Optional.empty());
        when(roles.findByRoleName("ADMIN")).thenReturn(Optional.empty());

        initializer("s3cret", "admin@test.com", "Admin123").createAdminUser();

        ArgumentCaptor<User> saved = ArgumentCaptor.forClass(User.class);
        verify(users).save(saved.capture());
        User admin = saved.getValue();
        assertThat(admin.getEmail()).isEqualTo("admin@test.com");
        assertThat(encoder.matches("Admin123", admin.getPassword())).isTrue();
        assertThat(admin.getRoles()).extracting(Role::getRoleName).containsExactly("ADMIN");
        verify(roles).save(any(Role.class));
    }

    @Test
    void reusesExistingAdminRole() {
        Role existingRole = new Role();
        existingRole.setRoleName("ADMIN");
        when(users.findByEmail("admin@test.com")).thenReturn(Optional.empty());
        when(roles.findByRoleName("ADMIN")).thenReturn(Optional.of(existingRole));

        initializer("s3cret", "admin@test.com", "Admin123").createAdminUser();

        verify(roles, never()).save(any());
    }

    @Test
    void leavesExistingUserUnchanged() {
        when(users.findByEmail("admin@test.com")).thenReturn(Optional.of(new User()));

        initializer("s3cret", "admin@test.com", "Admin123").createAdminUser();

        verify(users, never()).save(any());
    }

    @Test
    void skipsAdminWhenNotConfiguredAndRejectsHalfConfig() {
        initializer("s3cret", "", "").createAdminUser();
        verify(users, never()).save(any());

        assertThatThrownBy(() -> initializer("s3cret", "admin@test.com", "").createAdminUser())
                .isInstanceOf(IllegalStateException.class);
    }
}
