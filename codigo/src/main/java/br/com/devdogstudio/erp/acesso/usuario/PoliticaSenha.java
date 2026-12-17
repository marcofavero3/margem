package br.com.devdogstudio.erp.acesso.usuario;

import br.com.devdogstudio.erp.compartilhado.erro.RegraNegocioException;

import java.nio.charset.StandardCharsets;

/**
 * Tamanho da senha: de 8 caracteres a 72 bytes em UTF-8 (docs/seguranca.md, seção 3). O bcrypt ignora
 * o que passa de 72 bytes; a senha maior é recusada em vez de cortada sem avisar.
 */
public final class PoliticaSenha {

    public static final int MINIMO_CARACTERES = 8;
    public static final int MAXIMO_BYTES = 72;

    private PoliticaSenha() {
    }

    /** Para quem define senha (troca, cadastro). O login não usa: senha fora da regra só não confere. */
    public static void exigirValida(String senha, String campo) {
        if (senha == null || senha.codePointCount(0, senha.length()) < MINIMO_CARACTERES) {
            throw new RegraNegocioException(campo, "A senha precisa ter pelo menos " + MINIMO_CARACTERES + " caracteres");
        }
        if (!cabeNoBcrypt(senha)) {
            throw new RegraNegocioException(campo, "A senha é longa demais: use até " + MAXIMO_BYTES
                    + " letras e números (acentos e símbolos contam mais)");
        }
    }

    public static boolean cabeNoBcrypt(String senha) {
        return senha != null && senha.getBytes(StandardCharsets.UTF_8).length <= MAXIMO_BYTES;
    }
}
