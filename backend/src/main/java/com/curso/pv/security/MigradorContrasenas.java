package com.curso.pv.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;

/**
 * CORRECCION V-03 (contrasenas en texto plano): al arrancar la aplicacion,
 * toda contrasena que no tenga ya formato BCrypt ($2a$/$2b$/$2y$) se reemplaza
 * por su hash. Es idempotente, de modo que las bases ya sembradas en texto
 * plano quedan protegidas sin intervencion manual y el login sigue funcionando.
 */
@Component
public class MigradorContrasenas implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(MigradorContrasenas.class);

    private final JdbcTemplate jdbc;
    private final PasswordEncoder codificador;

    public MigradorContrasenas(JdbcTemplate jdbc, PasswordEncoder codificador) {
        this.jdbc = jdbc;
        this.codificador = codificador;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        List<Map<String, Object>> enClaro = jdbc.queryForList(
                "SELECT id, password FROM usuarios WHERE password NOT LIKE '$2a$%' "
                        + "AND password NOT LIKE '$2b$%' AND password NOT LIKE '$2y$%'");
        for (Map<String, Object> fila : enClaro) {
            jdbc.update("UPDATE usuarios SET password = ? WHERE id = ?",
                    codificador.encode(String.valueOf(fila.get("password"))), fila.get("id"));
        }
        if (!enClaro.isEmpty()) {
            log.info("Migracion V-03: {} contrasenas convertidas a BCrypt", enClaro.size());
        }
    }
}
