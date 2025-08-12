package com.security.service;


import com.security.config.JwtService;
import com.security.dto.AuthRequest;
import com.security.dto.AuthResponse;
import com.security.dto.RegisterRequest;
import com.security.entity.User;
import com.security.entity.passwordResetToken.PasswordResetToken;
import com.security.repository.UserRepository;

import com.security.repository.passwordResetTokenRepository.PasswordResetTokenRepository;
import com.security.utils.ValidationUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Optional;


@Service
public class AuthService {


    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final BCryptPasswordEncoder encoder;
    private final PasswordResetTokenRepository tokenRepository;


    @Autowired
    public AuthService(UserRepository userRepository, JwtService jwtService, BCryptPasswordEncoder encoder, PasswordResetTokenRepository tokenRepository) {
        this.userRepository = userRepository;
        this.jwtService = jwtService;
        this.encoder = encoder;
        this.tokenRepository = tokenRepository;
    }


    public void register(RegisterRequest registerRequest) {
      /*  var user = User.builder()
                .username(registerRequest.username())
                .password(encoder.encode(registerRequest.password()))
                .role("USER")
                .build();*/


        if (!ValidationUtils.isValidEmail(registerRequest.email())){
            throw new IllegalArgumentException("Invalid email format");
        }
        if (!ValidationUtils.isValidPassword(registerRequest.password())){
            throw new IllegalArgumentException("Invalid  Password");
        }

        var user = new User();
        user.setUsername(registerRequest.username());
        user.setPassword(encoder.encode(registerRequest.password()));
        user.setEmail(registerRequest.email());
        user.setRole("USER");
        userRepository.save(user);



    }


    public AuthResponse login(AuthRequest request) {
        if (!ValidationUtils.isValidPassword(request.password())){
            throw new IllegalArgumentException("Invalid Password");
        }
        var user = userRepository.findByUsername(request.username()).orElseThrow(() -> new RuntimeException("Invalid Username"));
        if (!encoder.matches(request.password(), user.getPassword())) {
            throw new RuntimeException("Invalid password");
        }

        String token = jwtService.generateToken(request.username());
        return new AuthResponse(token);
    }



    public String requestPasswordReset(String username, String email) {
        Optional<User> userOpt = userRepository.findByUsername(username);
        if (userOpt.isEmpty() || !userOpt.get().getEmail().equals(email)) {
            throw new RuntimeException("Username or email is incorrect"); // General message for security (don't say which is incorrect)
        }
        User user = userOpt.get();

// If previous token exists, delete it (to avoid multiple tokens)
        tokenRepository.findAll().stream() // Simple, but use better query in production
                .filter(t -> t.getUser().getId().equals(user.getId()))
                .forEach(tokenRepository::delete);

        PasswordResetToken token = new PasswordResetToken(user);
        tokenRepository.save(token);
        return token.getToken(); // Return the token for the user to see
    }

    public void resetPassword(String token, String newPassword) {
        if (!ValidationUtils.isValidPassword(newPassword)) {
            throw new IllegalArgumentException("Invalid Password");
        }

        PasswordResetToken resetToken = tokenRepository.findByToken(token);
        if (resetToken == null || resetToken.isExpired()) {
            throw new RuntimeException("Invalid or expired token");
        }

        User user = resetToken.getUser();
        user.setPassword(encoder.encode(newPassword)); // Hash the new password with BCrypt
        userRepository.save(user);
        tokenRepository.delete(resetToken); // Invalidate the token
    }

}
