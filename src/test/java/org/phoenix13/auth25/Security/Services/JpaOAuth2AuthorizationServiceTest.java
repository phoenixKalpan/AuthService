package org.phoenix13.auth25.Security.Services;

import org.junit.jupiter.api.Test;
import org.phoenix13.auth25.Security.models.Authorization;
import org.phoenix13.auth25.Security.repository.AuthorizationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JpaOAuth2AuthorizationServiceTest {

    @Test
    void accessTokenWithNumericUserIdClaimCanBeReadBack() {
        RegisteredClient client = RegisteredClient.withId("client-1")
                .clientId("productservice")
                .clientSecret("secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://example.com/callback")
                .build();
        RegisteredClientRepository clients = mock(RegisteredClientRepository.class);
        when(clients.findById("client-1")).thenReturn(client);

        AuthorizationRepository repository = mock(AuthorizationRepository.class);
        AtomicReference<Authorization> stored = new AtomicReference<>();
        when(repository.save(any(Authorization.class))).thenAnswer(inv -> {
            stored.set(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(repository.findByAccessTokenValue("access-token")).thenAnswer(inv -> Optional.ofNullable(stored.get()));

        JpaOAuth2AuthorizationService service = new JpaOAuth2AuthorizationService(repository, clients);

        // Same shape as the claims the token customizer writes: a mutable map with a numeric userId.
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "asha@example.com");
        claims.put("userId", 42L);
        Instant now = Instant.now();
        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, "access-token", now, now.plusSeconds(300), Set.of("openid"));
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                .id("auth-1")
                .principalName("asha@example.com")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(accessToken, metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, claims))
                .build();

        service.save(authorization);
        OAuth2Authorization found = service.findByToken("access-token", OAuth2TokenType.ACCESS_TOKEN);

        assertThat(found).isNotNull();
        assertThat(found.getAccessToken().getClaims()).containsEntry("userId", 42L);
    }
}
