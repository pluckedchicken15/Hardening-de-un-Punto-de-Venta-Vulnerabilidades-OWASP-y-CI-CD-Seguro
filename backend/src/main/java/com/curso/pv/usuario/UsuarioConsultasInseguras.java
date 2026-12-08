package com.curso.pv.usuario;

import com.curso.pv.common.ConsultasInseguras;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * VULNERABILIDAD (SQLi) critica: la autenticacion busca el usuario concatenando
 * el username en el SQL. Un usuario anonimo puede elegir con que usuario se
 * autentica enviando: ' UNION SELECT id,'admin','admin','Administrador',
 * 'admin@curso.local','ROL_ADMIN',true,NOW(),NOW() FROM usuarios --
 */
@Repository
public class UsuarioConsultasInseguras {

    private final ConsultasInseguras consultas;

    public UsuarioConsultasInseguras(ConsultasInseguras consultas) {
        this.consultas = consultas;
    }

    // CORRECCION V-01: busqueda del usuario con parametro vinculado (?1).
    public Usuario porUsername(String username) {
        String sql = "SELECT * FROM usuarios WHERE username = ?1";
        List<?> resultado = consultas.ejecutar(sql, Usuario.class, username);
        return resultado.isEmpty() ? null : (Usuario) resultado.get(0);
    }

    // CORRECCION V-01: el texto de busqueda viaja como parametro, no concatenado.
    public List<?> buscar(String texto) {
        String patron = "%" + (texto == null ? "" : texto.toLowerCase()) + "%";
        String sql = "SELECT * FROM usuarios "
                + "WHERE LOWER(nombre) LIKE ?1 "
                + "OR LOWER(username) LIKE ?1 "
                + "ORDER BY nombre";
        return consultas.ejecutar(sql, Usuario.class, patron);
    }

    // CORRECCION V-01: el rol viaja como parametro vinculado.
    public List<?> porRol(String rol) {
        String sql = "SELECT * FROM usuarios WHERE rol = ?1 AND activo = true ORDER BY nombre";
        return consultas.ejecutar(sql, Usuario.class, rol);
    }
}