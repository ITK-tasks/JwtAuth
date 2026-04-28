package com.itk.JwtAuth.service;

import com.itk.JwtAuth.dto.LoginRequest;
import com.itk.JwtAuth.dto.LoginResponse;
import com.itk.JwtAuth.dto.RefreshTokenRequest;
import com.itk.JwtAuth.dto.RegisterRequest;
import com.itk.JwtAuth.enums.UserRole;
import com.itk.JwtAuth.exception.InvalidRefreshTokenException;
import com.itk.JwtAuth.exception.NotFoundException;
import com.itk.JwtAuth.model.User;
import com.itk.JwtAuth.repository.UserRepository;
import com.itk.JwtAuth.util.JWTUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Lazy;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;

@Service
@Slf4j
public class AuthService {

    private static final int MAX_FAILED_ATTEMPTS = 5;

    private final UserRepository userRepository;
    private final JWTUtils jwtUtils;
    private final AuthenticationManager authenticationManager;
    private final PasswordEncoder passwordEncoder;

    public AuthService(UserRepository userRepository, JWTUtils jwtUtils, AuthenticationManager authenticationManager, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.jwtUtils = jwtUtils;
        this.authenticationManager = authenticationManager;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public LoginResponse login(LoginRequest loginRequest) {
        try {authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            loginRequest.getUsername(),
                            loginRequest.getPassword()));
            User user = userRepository.findByUsername(loginRequest.getUsername())
                    .orElseThrow(() -> new NotFoundException("Пользователь не найден"));
            user.setFailedLoginAttempts(0);
            userRepository.save(user);
            String token = jwtUtils.generateToken(user);
            String refreshToken = jwtUtils.generateRefreshToken(new HashMap<>(), user);
            log.info("Successful login: {}", loginRequest.getUsername());
            return LoginResponse.builder()
                    .token(token)
                    .refreshToken(refreshToken)
                    .username(user.getUsername())
                    .role(user.getRole().name())
                    .build();
        } catch (BadCredentialsException e) {
            handleFailedLogin(loginRequest.getUsername());
            throw e;
        }
    }

    @Transactional
    public void register(RegisterRequest registerRequest) {
        User user = new User();
        user.setUsername(registerRequest.getUsername());
        user.setPassword(passwordEncoder.encode(registerRequest.getPassword()));
        user.setRole(UserRole.USER);
        user.setAccountNonLocked(true);
        userRepository.save(user);
        log.info("New user registered: {}", registerRequest.getUsername());
    }

    @Transactional(readOnly = true)
    public LoginResponse refreshToken(RefreshTokenRequest refreshTokenRequest) {
        String refreshToken = refreshTokenRequest.getRefreshToken();
        String username = jwtUtils.extractUsername(refreshToken);
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new NotFoundException("Пользователь не найден"));
        if (!"refresh".equals(jwtUtils.extractTokenType(refreshToken))) {
            throw new InvalidRefreshTokenException("Invalid token type");
        }
        if (jwtUtils.isTokenValid(refreshToken, user)) {
            String newToken = jwtUtils.generateToken(user);
            return LoginResponse.builder()
                    .token(newToken)
                    .refreshToken(refreshToken)
                    .username(user.getUsername())
                    .role(user.getRole().name())
                    .build();
        }
        throw new InvalidRefreshTokenException("Invalid refresh token");
    }

    @Transactional
    private void handleFailedLogin(String username) {
        userRepository.findByUsername(username).ifPresent(user -> {
            user.setFailedLoginAttempts(user.getFailedLoginAttempts() + 1);
            if (user.getFailedLoginAttempts() >= MAX_FAILED_ATTEMPTS) {
                user.setAccountNonLocked(false);
                log.warn("Account locked due to failed attempts: {}", username);
            }
            userRepository.save(user);
            log.warn("Failed login attempt {} for user: {}",
                    user.getFailedLoginAttempts(), username);
        });
    }

    @Transactional
    public void unlockAccount(Long userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));
        user.setAccountNonLocked(true);
        user.setFailedLoginAttempts(0);
        userRepository.save(user);
        log.info("Account unlocked: {}", user.getUsername());
    }
}