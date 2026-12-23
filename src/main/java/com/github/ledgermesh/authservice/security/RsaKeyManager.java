package com.github.ledgermesh.authservice.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

@Slf4j
@Component
@Getter
public class RsaKeyManager {

    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String keyId;
    private final Map<String, Object> jwkSet;
    private final String jwksETag;

    public RsaKeyManager(JwtProperties jwtProperties) {
        JwtProperties.RsaProperties rsaProps = jwtProperties.getRsa();
        boolean hasConfiguredKeys = rsaProps != null
                && isNotBlank(rsaProps.getPrivateKey())
                && isNotBlank(rsaProps.getPublicKey());

        if (hasConfiguredKeys) {
            this.privateKey = parsePrivateKey(rsaProps.getPrivateKey());
            this.publicKey = parsePublicKey(rsaProps.getPublicKey());
            log.info("Loaded configured RSA keypair for JWT signing (RS256)");
        } else {
            KeyPair keyPair = Jwts.SIG.RS256.keyPair().build();
            this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
            this.publicKey = (RSAPublicKey) keyPair.getPublic();
            log.warn("No RSA keys configured in jwt.rsa.* — generated ephemeral RSA-2048 keypair for development. "
                    + "Configure JWT_PRIVATE_KEY and JWT_PUBLIC_KEY in production.");
        }

        String configuredKeyId = rsaProps != null ? rsaProps.getKeyId() : null;
        this.keyId = isNotBlank(configuredKeyId)
                ? configuredKeyId.trim()
                : computeThumbprintKeyId(this.publicKey);

        RsaPublicJwk publicJwk = Jwks.builder()
                .key(this.publicKey)
                .id(this.keyId)
                .publicKeyUse("sig")
                .algorithm("RS256")
                .build();

        this.jwkSet = Map.of("keys", List.of(publicJwk));
        this.jwksETag = computeETag(this.keyId, publicJwk);
    }

    private RSAPrivateKey parsePrivateKey(String pem) {
        try {
            byte[] decoded = Base64.getDecoder().decode(stripPemHeaders(pem));
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return (RSAPrivateKey) keyFactory.generatePrivate(new PKCS8EncodedKeySpec(decoded));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to parse RSA private key (expected PKCS#8 PEM/Base64)", e);
        }
    }

    private RSAPublicKey parsePublicKey(String pem) {
        try {
            byte[] decoded = Base64.getDecoder().decode(stripPemHeaders(pem));
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return (RSAPublicKey) keyFactory.generatePublic(new X509EncodedKeySpec(decoded));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to parse RSA public key (expected X.509 PEM/Base64)", e);
        }
    }

    private String stripPemHeaders(String pem) {
        return pem
                .replaceAll("-----BEGIN [A-Z ]+-----", "")
                .replaceAll("-----END [A-Z ]+-----", "")
                .replaceAll("\\s+", "");
    }

    private String computeThumbprintKeyId(RSAPublicKey publicKey) {
        RsaPublicJwk jwk = Jwks.builder().key(publicKey).build();
        return jwk.thumbprint().toString();
    }

    private String computeETag(String kid, RsaPublicJwk jwk) {
        try {
            String material = kid + ":" + jwk.get("n") + ":" + jwk.get("e");
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(material.getBytes(StandardCharsets.UTF_8));
            return "\"" + HexFormat.of().formatHex(digest).substring(0, 16) + "\"";
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }

    private boolean isNotBlank(String value) {
        return value != null && !value.isBlank();
    }
}
