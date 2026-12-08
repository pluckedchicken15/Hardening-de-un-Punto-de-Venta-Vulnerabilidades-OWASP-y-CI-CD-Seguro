package com.curso.pv.integracion;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/**
 * CORRECCION V-04 (SSRF): el servidor solo consulta URLs que superan una
 * validacion estricta: esquema https, host en lista blanca, que no resuelva a
 * una direccion interna, y sin seguir redirecciones. Ademas no se devuelve el
 * cuerpo de la respuesta ni el detalle del error, para no filtrar informacion
 * interna. Se elimina la verificacion de hosts (escaneo de puertos).
 */
@Service
public class IntegracionServicio {

    private static final Logger log = LoggerFactory.getLogger(IntegracionServicio.class);

    // Lista blanca de hosts externos permitidos (ajustar a las integraciones reales).
    private static final Set<String> HOSTS_PERMITIDOS = Set.of(
            "api.github.com",
            "jsonplaceholder.typicode.com");

    private final RestTemplate cliente = crearCliente();

    private static RestTemplate crearCliente() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(HttpURLConnection conexion, String metodo) throws IOException {
                super.prepareConnection(conexion, metodo);
                // CORRECCION V-04: no seguir redirecciones (evita saltar a un host interno)
                conexion.setInstanceFollowRedirects(false);
            }
        };
        factory.setConnectTimeout(3000);
        factory.setReadTimeout(3000);
        return new RestTemplate(factory);
    }

    /** Valida la URL o lanza IllegalArgumentException con el motivo del rechazo. */
    private void validarUrl(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (Exception e) {
            throw new IllegalArgumentException("URL invalida");
        }
        String esquema = uri.getScheme();
        if (esquema == null || !esquema.equalsIgnoreCase("https")) {
            throw new IllegalArgumentException("Solo se permiten URLs https");
        }
        String host = uri.getHost();
        if (host == null) {
            throw new IllegalArgumentException("URL sin host");
        }
        if (!HOSTS_PERMITIDOS.contains(host.toLowerCase())) {
            throw new IllegalArgumentException("Host no permitido");
        }
        try {
            for (InetAddress dir : InetAddress.getAllByName(host)) {
                if (dir.isLoopbackAddress() || dir.isAnyLocalAddress() || dir.isSiteLocalAddress()
                        || dir.isLinkLocalAddress() || dir.isMulticastAddress()
                        || dir.getHostAddress().startsWith("169.254")) {
                    throw new IllegalArgumentException("La URL resuelve a una direccion interna");
                }
            }
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("No se pudo resolver el host");
        }
    }

    public Map<String, Object> consultarUrl(String url) {
        Map<String, Object> respuesta = new HashMap<>();
        try {
            validarUrl(url);
        } catch (IllegalArgumentException rechazo) {
            respuesta.put("url", url);
            respuesta.put("estado", "RECHAZADO");
            respuesta.put("motivo", rechazo.getMessage());
            return respuesta;
        }
        log.info("Consultando URL externa permitida: {}", url);
        try {
            String cuerpo = cliente.getForObject(url, String.class);
            respuesta.put("url", url);
            respuesta.put("estado", "OK");
            // No se devuelve el contenido completo, solo su tamano
            respuesta.put("longitud", cuerpo != null ? cuerpo.length() : 0);
        } catch (Exception error) {
            respuesta.put("url", url);
            respuesta.put("estado", "ERROR");
            respuesta.put("error", "No se pudo completar la consulta");
        }
        return respuesta;
    }

    public Map<String, Object> enviarPost(String url, Map<String, Object> cuerpo) {
        Map<String, Object> respuesta = new HashMap<>();
        try {
            validarUrl(url);
        } catch (IllegalArgumentException rechazo) {
            respuesta.put("url", url);
            respuesta.put("estado", "RECHAZADO");
            respuesta.put("motivo", rechazo.getMessage());
            return respuesta;
        }
        log.info("POST a URL externa permitida: {}", url);
        try {
            cliente.postForObject(url, cuerpo, String.class);
            respuesta.put("url", url);
            respuesta.put("estado", "OK");
        } catch (Exception error) {
            respuesta.put("url", url);
            respuesta.put("estado", "ERROR");
            respuesta.put("error", "No se pudo completar la peticion");
        }
        return respuesta;
    }
}
