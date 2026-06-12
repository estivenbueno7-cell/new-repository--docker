package com.example.demo.services;

import java.nio.charset.StandardCharsets;
import java.util.Date;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.example.demo.models.Usuario;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;

@Service
public class JwtService {

    // 🔐 con fallback para evitar crashes en Render/Local
    @Value("${JWT_SECRET:dev-secret-change-me}")
    private String secretCode;

    private SecretKey jwtSecret;

    private final long jwtExpirationMs = 86400000; // 1 día

    @PostConstruct
    public void init() {
        // seguridad mínima para evitar claves inválidas
        if (secretCode == null || secretCode.trim().isEmpty()) {
            secretCode = "dev-secret-change-me-dev-secret-change-me-dev-secret";
        }

        // HS512 necesita clave suficientemente larga
        this.jwtSecret = Keys.hmacShaKeyFor(
                secretCode.getBytes(StandardCharsets.UTF_8)
        );
    }

    public String generateJwtToken(Usuario usuario) {
        return Jwts.builder()
                .setSubject(usuario.getEmail())
                .claim("rol", usuario.getRol())
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + jwtExpirationMs))
                .signWith(jwtSecret, SignatureAlgorithm.HS512)
                .compact();
    }

    public boolean validateJwtToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(jwtSecret)
                    .build()
                    .parseClaimsJws(token);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    public String extractToken(String authHeader) {
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7);
        }
        return null;
    }

    public String getEmailFromToken(String token) {
        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(jwtSecret)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            return claims.getSubject();
        } catch (Exception e) {
            return null;
        }
    }

    public String getRolFromToken(String token) {
        try {
            Claims claims = Jwts.parserBuilder()
                    .setSigningKey(jwtSecret)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();

            return claims.get("rol", String.class);
        } catch (Exception e) {
            return null;
        }
    }
}