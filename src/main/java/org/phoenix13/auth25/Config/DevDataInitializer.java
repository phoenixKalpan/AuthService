package org.phoenix13.auth25.Config;

import org.phoenix13.auth25.models.Role;
import org.phoenix13.auth25.models.User;
import org.phoenix13.auth25.repositories.RoleRepository;
import org.phoenix13.auth25.repositories.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.stereotype.Component;

import java.util.UUID;

/**
 * Local-development bootstrap, OFF by default (auth.dev-bootstrap.enabled=false).
 *
 * When enabled it makes a fresh database usable for a demo without hand-written SQL:
 *  1. registers one OAuth2 client (authorization_code, refresh_token, client_credentials), and
 *  2. optionally creates an ADMIN user, so the login -> JWT -> ProductService write flow can be tried.
 *
 * Secrets come only from environment variables; nothing is hard-coded. Both steps are idempotent:
 * an existing client or user is left untouched, so restarting the service is safe.
 */
@Component
@ConditionalOnProperty(name = "auth.dev-bootstrap.enabled", havingValue = "true")
public class DevDataInitializer implements ApplicationRunner {

    static final String ADMIN_ROLE = "ADMIN";
    private static final Logger log = LoggerFactory.getLogger(DevDataInitializer.class);

    private final RegisteredClientRepository clientRepository;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final String adminEmail;
    private final String adminPassword;

    public DevDataInitializer(RegisteredClientRepository clientRepository,
                              UserRepository userRepository,
                              RoleRepository roleRepository,
                              PasswordEncoder passwordEncoder,
                              @Value("${auth.dev-bootstrap.client-id:dev-client}") String clientId,
                              @Value("${auth.dev-bootstrap.client-secret:}") String clientSecret,
                              @Value("${auth.dev-bootstrap.redirect-uri:https://oauth.pstmn.io/v1/callback}") String redirectUri,
                              @Value("${auth.dev-bootstrap.admin-email:}") String adminEmail,
                              @Value("${auth.dev-bootstrap.admin-password:}") String adminPassword) {
        this.clientRepository = clientRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.redirectUri = redirectUri;
        this.adminEmail = adminEmail;
        this.adminPassword = adminPassword;
    }

    @Override
    public void run(ApplicationArguments args) {
        log.warn("Dev bootstrap is enabled. Do not enable it in a shared or production environment.");
        registerClient();
        createAdminUser();
    }

    void registerClient() {
        if (clientSecret.isBlank()) {
            throw new IllegalStateException(
                    "auth.dev-bootstrap.client-secret (AUTH_DEV_CLIENT_SECRET) must be set when dev bootstrap is enabled");
        }
        if (clientRepository.findByClientId(clientId) != null) {
            log.info("OAuth2 client '{}' already exists - leaving it unchanged", clientId);
            return;
        }
        RegisteredClient client = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(clientSecret))   // stored hashed, like user passwords
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .redirectUri(redirectUri)
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                // No consent screen for the local dev client, to keep the demo flow short.
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
                .build();
        clientRepository.save(client);
        log.info("Registered OAuth2 client '{}' with redirect URI {}", clientId, redirectUri);
    }

    void createAdminUser() {
        if (adminEmail.isBlank() && adminPassword.isBlank()) {
            return;   // admin user is optional
        }
        if (adminEmail.isBlank() || adminPassword.isBlank()) {
            throw new IllegalStateException(
                    "Set both AUTH_DEV_ADMIN_EMAIL and AUTH_DEV_ADMIN_PASSWORD, or neither");
        }
        if (userRepository.findByEmail(adminEmail).isPresent()) {
            log.info("User '{}' already exists - leaving it unchanged", adminEmail);
            return;
        }
        Role adminRole = roleRepository.findByRoleName(ADMIN_ROLE).orElseGet(() -> {
            Role role = new Role();
            role.setRoleName(ADMIN_ROLE);
            return roleRepository.save(role);
        });
        User admin = new User();
        admin.setEmail(adminEmail);
        admin.setPassword(passwordEncoder.encode(adminPassword));
        admin.getRoles().add(adminRole);
        userRepository.save(admin);
        log.info("Created ADMIN user '{}'", adminEmail);
    }
}
