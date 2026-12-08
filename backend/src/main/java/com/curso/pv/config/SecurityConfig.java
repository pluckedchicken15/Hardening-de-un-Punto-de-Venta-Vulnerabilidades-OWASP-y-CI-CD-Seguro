package com.curso.pv.config;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import com.curso.pv.security.UsuariosDetailsService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain cadenaDeSeguridad(HttpSecurity http,
                                                 HttpSessionSecurityContextRepository contextoRepositorio) throws Exception {
        http
                // VULNERABILIDAD: sin proteccion CSRF
                .csrf(csrf -> csrf.disable())
                .cors(cors -> { })
                // VULNERABILIDAD: sin CSP ni demas cabeceras de seguridad
                .headers(headers -> { })

                // VULNERABILIDAD: la sesion no se renueva al iniciar sesion (session fixation)
                .sessionManagement(sesion -> sesion
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        .sessionFixation(fixacion -> { }))

                // VULNERABILIDAD: se reutiliza la sesion existente sin validar su origen
                .securityContext(contexto -> contexto.securityContextRepository(contextoRepositorio))

                // CORRECCION V-02 (Broken Access Control): denegar por defecto y
                // exigir rol por ruta. Solo salud, login y registro son publicos.
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/salud").permitAll()
                        .requestMatchers("/api/auth/login", "/api/auth/registro").permitAll()
                        .requestMatchers("/api/usuarios/**").hasAuthority("ROL_ADMIN")
                        .requestMatchers("/api/reportes/base-datos").hasAuthority("ROL_ADMIN")
                        .requestMatchers("/api/integraciones/**").hasAuthority("ROL_ADMIN")
                        .requestMatchers("/api/configuracion/**", "/api/diagnostico").hasAuthority("ROL_ADMIN")
                        .anyRequest().authenticated())

                // CORRECCION V-02: HTTP Basic deshabilitado; la sesion se abre solo por /login
                .httpBasic(basic -> basic.disable())
                .formLogin(form -> form.disable())
                .logout(logout -> logout.disable());

        return http.build();
    }

    @Bean
    public HttpSessionSecurityContextRepository contextoRepositorio() {
        // VULNERABILIDAD: la sesion se guarda tal cual en el contenedor, sin cifrar
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    public SecurityContextRepository securityContextRepository(HttpSessionSecurityContextRepository repositorio) {
        return repositorio;
    }

    @Bean
    public DaoAuthenticationProvider proveedorDeAutenticacion(UsuariosDetailsService detailsService) {
        DaoAuthenticationProvider proveedor = new DaoAuthenticationProvider(detailsService);
        // CORRECCION V-03: las contrasenas se verifican con BCrypt, no en texto plano
        proveedor.setPasswordEncoder(passwordEncoder());
        return proveedor;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        // CORRECCION V-03: BCrypt con factor de costo 12
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration configuration) throws Exception {
        return configuration.getAuthenticationManager();
    }
}