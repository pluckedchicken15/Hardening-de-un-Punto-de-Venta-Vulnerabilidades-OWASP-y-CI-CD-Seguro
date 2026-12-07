package com.curso.pv.integracion;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.List;

import java.util.HashMap;
import java.util.Map;

@Service
public class IntegracionServicio {

    private static final Logger log = LoggerFactory.getLogger(IntegracionServicio.class);

    private final RestTemplate cliente = crearCliente();
    private final List<String> hostsPermitidos;

    public IntegracionServicio(@Value("${app.integraciones.hosts-permitidos:}") List<String> hostsPermitidos) {
        this.hostsPermitidos = hostsPermitidos.stream().map(String::trim).filter(h -> !h.isEmpty()).toList();
    }

    /** MITIGACION: el cliente HTTP no sigue redirecciones (evita saltar a hosts internos). */
    private static RestTemplate crearCliente() {
        SimpleClientHttpRequestFactory fabrica = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(HttpURLConnection conexion, String metodo) throws IOException {
                super.prepareConnection(conexion, metodo);
                conexion.setInstanceFollowRedirects(false);
            }
        };
        fabrica.setConnectTimeout(3000);
        fabrica.setReadTimeout(5000);
        return new RestTemplate(fabrica);
    }

    /**
     * MITIGACION (A10, CWE-918): solo https, solo hosts de la lista blanca y nunca
     * direcciones loopback, privadas, link-local (169.254.x.x) ni wildcard.
     */
    void validarUrl(String url) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("URL no permitida");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || !hostsPermitidos.contains(uri.getHost().toLowerCase())) {
            throw new IllegalArgumentException("URL no permitida");
        }
        try {
            for (InetAddress ip : InetAddress.getAllByName(uri.getHost())) {
                if (ip.isAnyLocalAddress() || ip.isLoopbackAddress() || ip.isLinkLocalAddress()
                        || ip.isSiteLocalAddress() || ip.isMulticastAddress()) {
                    throw new IllegalArgumentException("URL no permitida");
                }
            }
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("URL no permitida");
        }
    }

    /**
     * VULNERABILIDAD (SSRF): el backend realiza la peticion a una URL que elige
     * el usuario sin ninguna validacion. Permite:
     *   - alcanzar servicios internos (localhost, red interna)
     *   - consultar metadatos de la nube en 169.254.169.254
     *   - leer archivos locales con el esquema file://
     *   - redirigir el trafico a terceros (pivote para escanear puertos)
     */
    public Map<String, Object> consultarUrl(String url) {
        Map<String, Object> respuesta = new HashMap<>();

        try {
            validarUrl(url);
            String cuerpo = cliente.getForObject(url, String.class);

            respuesta.put("url", url);
            respuesta.put("estado", "OK");
            // VULNERABILIDAD: se devuelve el contenido completo de la respuesta interna
            respuesta.put("contenido", cuerpo);
            respuesta.put("longitud", cuerpo != null ? cuerpo.length() : 0);
        } catch (IllegalArgumentException error) {
            respuesta.put("estado", "RECHAZADO");
            respuesta.put("error", "URL no permitida");
        } catch (Exception error) {
            respuesta.put("estado", "ERROR");
            respuesta.put("error", "No se pudo completar la solicitud");
        }

        return respuesta;
    }

    /**
     * (SSRF con metodo POST): misma vulnerabilidad que consultarUrl,
     * pero permite enviar un cuerpo y cabeceras al servicio interno.
     */
    public Map<String, Object> enviarPost(String url, Map<String, Object> cuerpo) {
        Map<String, Object> respuesta = new HashMap<>();

        try {
            validarUrl(url);
            String resultado = cliente.postForObject(url, cuerpo, String.class);
            respuesta.put("url", url);
            respuesta.put("estado", "OK");
            respuesta.put("contenido", resultado);
        } catch (IllegalArgumentException error) {
            respuesta.put("estado", "RECHAZADO");
            respuesta.put("error", "URL no permitida");
        } catch (Exception error) {
            respuesta.put("estado", "ERROR");
            respuesta.put("error", "No se pudo completar la solicitud");
        }

        return respuesta;
    }
}
