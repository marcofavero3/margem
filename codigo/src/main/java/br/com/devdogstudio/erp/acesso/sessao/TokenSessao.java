package br.com.devdogstudio.erp.acesso.sessao;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Token opaco da sessão: 32 bytes aleatórios em base64url, só no cookie. No banco fica o SHA-256 dele
 * (docs/seguranca.md, seção 1).
 */
public final class TokenSessao {

    private static final SecureRandom ALEATORIO = new SecureRandom();
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private TokenSessao() {
    }

    public static String gerar() {
        byte[] bytes = new byte[32];
        ALEATORIO.nextBytes(bytes);
        return BASE64URL.encodeToString(bytes);
    }

    /**
     * SHA-256 do texto do token, como veio no cookie. Hash do texto, e não dos bytes decodificados: um
     * cookie adulterado que não é base64 válido só não acha sessão, sem erro de decodificação.
     */
    public static byte[] hash(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 sempre existe na JVM", e);
        }
    }
}
