package com.github.ledgermesh.authservice.security;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Getter
@Setter
@Component
@ConfigurationProperties(prefix = "jwt")
public class JwtProperties {

    private String issuer = "auth-service";
    private long accessTokenExpirationMs = 900_000L;
    private long refreshTokenExpirationMs = 604_800_000L;
    private long jwksCacheMaxAgeSeconds = 3600L;
    private RsaProperties rsa = new RsaProperties();

    @Getter
    @Setter
    public static class RsaProperties {
        private String keyId;
        private String privateKey;
        private String publicKey;
    }
}
