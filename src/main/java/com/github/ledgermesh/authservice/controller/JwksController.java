package com.github.ledgermesh.authservice.controller;

import com.github.ledgermesh.authservice.security.JwtProperties;
import com.github.ledgermesh.authservice.security.RsaKeyManager;
import lombok.RequiredArgsConstructor;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.util.Map;

@RestController
@RequiredArgsConstructor
public class JwksController {

    private final RsaKeyManager rsaKeyManager;
    private final JwtProperties jwtProperties;

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, Object>> jwks(
            @RequestHeader(value = HttpHeaders.IF_NONE_MATCH, required = false) String ifNoneMatch
    ) {
        String eTag = rsaKeyManager.getJwksETag();
        CacheControl cacheControl = CacheControl.maxAge(Duration.ofSeconds(jwtProperties.getJwksCacheMaxAgeSeconds()))
                .cachePublic();

        if (eTag.equals(ifNoneMatch)) {
            return ResponseEntity.status(HttpStatus.NOT_MODIFIED)
                    .cacheControl(cacheControl)
                    .eTag(eTag)
                    .build();
        }

        return ResponseEntity.ok()
                .cacheControl(cacheControl)
                .eTag(eTag)
                .body(rsaKeyManager.getJwkSet());
    }
}
