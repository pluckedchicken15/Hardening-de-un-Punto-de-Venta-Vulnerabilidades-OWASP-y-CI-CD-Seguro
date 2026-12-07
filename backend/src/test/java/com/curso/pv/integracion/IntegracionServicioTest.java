package com.curso.pv.integracion;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertThrows;

class IntegracionServicioTest {

    private final IntegracionServicio servicio = new IntegracionServicio(List.of("api.ejemplo.com"));

    @Test
    void rechazaLocalhost() {
        assertThrows(IllegalArgumentException.class, () -> servicio.validarUrl("http://localhost:8080/api/salud"));
    }

    @Test
    void rechazaMetadatosDeNube() {
        assertThrows(IllegalArgumentException.class, () -> servicio.validarUrl("http://169.254.169.254/latest/meta-data/"));
    }

    @Test
    void rechazaEsquemaFile() {
        assertThrows(IllegalArgumentException.class, () -> servicio.validarUrl("file:///etc/passwd"));
    }

    @Test
    void rechazaHostFueraDeListaBlanca() {
        assertThrows(IllegalArgumentException.class, () -> servicio.validarUrl("https://evil.example.org/"));
    }

    @Test
    void rechazaHttpAunqueElHostEsteEnLista() {
        assertThrows(IllegalArgumentException.class, () -> servicio.validarUrl("http://api.ejemplo.com/"));
    }
}
