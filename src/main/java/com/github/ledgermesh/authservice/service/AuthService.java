package com.github.ledgermesh.authservice.service;

import com.github.ledgermesh.authservice.dto.AuthResponse;
import com.github.ledgermesh.authservice.dto.LoginRequest;
import com.github.ledgermesh.authservice.dto.RefreshTokenRequest;
import com.github.ledgermesh.authservice.dto.RegisterRequest;
import com.github.ledgermesh.authservice.entity.RefreshToken;
import com.github.ledgermesh.authservice.entity.Role;
import com.github.ledgermesh.authservice.entity.User;
import com.github.ledgermesh.authservice.entity.UserRole;
import com.github.ledgermesh.authservice.entity.UserRoleId;
import com.github.ledgermesh.authservice.entity.UserStatus;
import com.github.ledgermesh.authservice.exception.EmailAlreadyExistsException;
import com.github.ledgermesh.authservice.exception.InvalidCredentialsException;
import com.github.ledgermesh.authservice.exception.InvalidRefreshTokenException;
import com.github.ledgermesh.authservice.repository.RefreshTokenRepository;
import com.github.ledgermesh.authservice.repository.RoleRepository;
import com.github.ledgermesh.authservice.repository.UserRepository;
import com.github.ledgermesh.authservice.repository.UserRoleRepository;
import com.github.ledgermesh.authservice.security.JwtProperties;
import com.github.ledgermesh.authservice.security.JwtService;
import com.github.ledgermesh.authservice.security.RefreshTokenHelper;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {

    private static final String DEFAULT_ROLE = "ROLE_USER";

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final UserRoleRepository userRoleRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final JwtProperties jwtProperties;
    private final RefreshTokenHelper refreshTokenHelper;

    @Transactional
    public AuthResponse register(RegisterRequest request, String deviceInfo, InetAddress ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmail(normalizedEmail)) {
            throw new EmailAlreadyExistsException(normalizedEmail);
        }

        Role defaultRole = roleRepository.findByName(DEFAULT_ROLE)
                .orElseThrow(() -> new IllegalStateException("Default role not found: " + DEFAULT_ROLE));

        User user = User.builder()
                .email(normalizedEmail)
                .passwordHash(passwordEncoder.encode(request.password()))
                .firstName(request.firstName().trim())
                .lastName(request.lastName().trim())
                .status(UserStatus.ACTIVE)
                .build();

        User savedUser = userRepository.save(user);

        UserRole userRole = UserRole.builder()
                .id(new UserRoleId(savedUser.getId(), defaultRole.getId()))
                .user(savedUser)
                .role(defaultRole)
                .build();
        userRoleRepository.save(userRole);

        List<String> roles = List.of(defaultRole.getName());
        return issueAuthResponse(savedUser, roles, UUID.randomUUID(), deviceInfo, ipAddress);
    }

    @Transactional
    public AuthResponse login(LoginRequest request, String deviceInfo, InetAddress ipAddress) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(normalizedEmail, request.password())
            );
        } catch (AuthenticationException ex) {
            throw new InvalidCredentialsException("Invalid email or password");
        }

        User user = userRepository.findWithRolesByEmail(normalizedEmail)
                .orElseThrow(() -> new InvalidCredentialsException("Invalid email or password"));

        List<String> roles = user.getUserRoles().stream()
                .map(userRole -> userRole.getRole().getName())
                .toList();

        return issueAuthResponse(user, roles, UUID.randomUUID(), deviceInfo, ipAddress);
    }

    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public AuthResponse refresh(RefreshTokenRequest request, String deviceInfo, InetAddress ipAddress) {
        String tokenHash = refreshTokenHelper.hashToken(request.refreshToken());

        RefreshToken existingToken = refreshTokenRepository.findWithUserAndRolesByTokenHash(tokenHash)
                .orElseThrow(() -> new InvalidRefreshTokenException("Invalid refresh token"));

        if (existingToken.isRevoked()) {
            refreshTokenRepository.revokeAllByFamilyId(existingToken.getFamilyId());
            throw new InvalidRefreshTokenException("Refresh token reuse detected");
        }

        if (existingToken.getExpiresAt().isBefore(Instant.now())) {
            existingToken.setRevoked(true);
            refreshTokenRepository.save(existingToken);
            throw new InvalidRefreshTokenException("Refresh token expired");
        }

        User user = existingToken.getUser();
        if (user.getStatus() != UserStatus.ACTIVE) {
            existingToken.setRevoked(true);
            refreshTokenRepository.save(existingToken);
            throw new InvalidRefreshTokenException("User account is not active");
        }

        existingToken.setRevoked(true);
        refreshTokenRepository.save(existingToken);

        List<String> roles = user.getUserRoles().stream()
                .map(userRole -> userRole.getRole().getName())
                .toList();

        return issueAuthResponse(user, roles, existingToken.getFamilyId(), deviceInfo, ipAddress);
    }

    private AuthResponse issueAuthResponse(
            User user,
            List<String> roles,
            UUID familyId,
            String deviceInfo,
            InetAddress ipAddress
    ) {
        String accessToken = jwtService.generateAccessToken(user, roles);
        String rawRefreshToken = refreshTokenHelper.generateRawToken();

        RefreshToken refreshToken = RefreshToken.builder()
                .user(user)
                .tokenHash(refreshTokenHelper.hashToken(rawRefreshToken))
                .familyId(familyId)
                .deviceInfo(truncateDeviceInfo(deviceInfo))
                .ipAddress(ipAddress)
                .expiresAt(Instant.now().plusMillis(jwtProperties.getRefreshTokenExpirationMs()))
                .revoked(false)
                .build();
        refreshTokenRepository.save(refreshToken);

        return new AuthResponse(
                accessToken,
                rawRefreshToken,
                "Bearer",
                jwtService.getAccessTokenExpirationMs() / 1000,
                user.getId(),
                user.getEmail(),
                roles
        );
    }

    private String truncateDeviceInfo(String deviceInfo) {
        if (deviceInfo == null || deviceInfo.isBlank()) {
            return null;
        }
        return deviceInfo.length() <= 255 ? deviceInfo : deviceInfo.substring(0, 255);
    }
}
