package com.example.demo.config;

import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.authentication.LdapAuthenticationProvider;
import org.springframework.security.ldap.authentication.BindAuthenticator;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;

import org.springframework.security.ldap.authentication.ad.ActiveDirectoryLdapAuthenticationProvider;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Configuración de seguridad de Spring Security.
 *
 * Objetivo:
 * - Proteger endpoints HTTP.
 * - Permitir autenticación contra 2 fuentes diferentes:
 *   1) Active Directory (AD) usando UPN: usuario@dominio
 *   2) LDAP genérico (por ejemplo OpenLDAP)
 *
 * La estrategia es:
 * - Definir un AuthenticationManager compuesto (ProviderManager) con 2 providers.
 * - Spring Security intenta autenticar con el provider 1; si falla, intenta con el provider 2.
 */
@Configuration // Le dice a Spring: "esta clase declara beans (@Bean) de configuración"
@EnableWebSecurity // Activa la integración de Spring Security con el contexto (filtros, configuración web, etc.)
public class SecurityConfig {

    /**
     * Controla el orden de intento de autenticación.
     *
     * Si no existe la propiedad app.auth.prefer, usa "AD" por default.
     * Valores esperados:
     * - "AD"   => intenta AD primero, luego LDAP
     * - "LDAP" => intenta LDAP primero, luego AD
     */
    @Value("${app.auth.prefer:AD}")
    private String prefer;

    // =========================
    // Propiedades de Active Directory
    // =========================

    /**
     * Dominio de AD. Ejemplo: corp.example.com
     * Se usa internamente por el provider de Active Directory para construir/validar el contexto.
     */
    @Value("${ad.domain}")
    private String adDomain;

    /**
     * URL del servidor LDAP de Active Directory.
     * Ejemplos:
     * - ldap://ad.corp.example.com:389
     */
    @Value("${ad.url}")
    private String adUrl;

    /**
     * Base DN (Distinguished Name) de tu directorio AD desde donde se buscarán usuarios/grupos.
     * Ejemplo: DC=corp,DC=example,DC=com
     */
    @Value("${ad.base-dn}")
    private String adBaseDn;

    // =========================
    // Propiedades de LDAP genérico (OpenLDAP u otro)
    // =========================

    /**
     * URL del servidor LDAP genérico.
     * Ejemplo: ldap://localhost:389
     */
    @Value("${ldap.url}")
    private String ldapUrl;

    /**
     * Base DN del LDAP genérico.
     * Ejemplo: dc=example,dc=local
     */
    @Value("${ldap.base-dn}")
    private String ldapBaseDn;

    /**
     * "Manager DN" o usuario de servicio (bind account) para que la app pueda conectarse al LDAP
     * y realizar búsquedas/operaciones.
     *
     * Ejemplo: cn=admin,dc=example,dc=local
     */
    @Value("${ldap.manager-dn}")
    private String ldapManagerDn;

    /**
     * Password del manager DN (bind account).
     */
    @Value("${ldap.manager-password}")
    private String ldapManagerPassword;

    /**
     * Patrón de DN para construir el DN del usuario que intenta autenticarse.
     * Ejemplo: uid={0},ou=people
     *
     * Donde {0} se reemplaza por el username que escribe el usuario.
     * Si el usuario escribe "juan", el DN final sería:
     * uid=juan,ou=people,dc=example,dc=local
     */
    @Value("${ldap.user-dn-pattern}")
    private String ldapUserDnPattern;

    /**
     * SecurityFilterChain:
     * - Es la forma  de definir la “cadena de filtros” y reglas de seguridad.
     * - Define:
     *   1) Si CSRF está habilitado o no
     *   2) Qué endpoints requieren autenticación
     *   3) Qué método de autenticación usar (aquí: HTTP Basic)
     *   4) Qué AuthenticationManager usar
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, AuthenticationManager authenticationManager) throws Exception {
        return http
                /**
                 * CSRF (Cross-Site Request Forgery):
                 * - Se usa principalmente cuando tienes sesiones/cookies en apps web tradicionales.
                 * - Para APIs REST (especialmente si usas tokens/JWT) normalmente se deshabilita.
                 */
                .csrf(csrf -> csrf.disable())


                .authenticationManager(authenticationManager)

                /**
                 * Reglas de autorización HTTP:
                 * - /health: público (no requiere login)
                 * - cualquier otra ruta: requiere estar autenticado
                 */
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/health").permitAll()
                        .anyRequest().authenticated()
                )

                /**
                 * httpBasic:
                 * - Habilita autenticación HTTP Basic (el popup del navegador).
                 * - Sirve para pruebas rápidas.
                 */
                .httpBasic(Customizer.withDefaults())

                /**
                 * build() construye la SecurityFilterChain final.
                 */
                .build();
    }

    /**
     * AuthenticationManager:
     * - Es el componente que Spring Security usa para autenticar credenciales (username/password).
     * - Aquí usamos ProviderManager, que permite tener una lista de AuthenticationProviders.
     *
     * ¿Cómo funciona ProviderManager?
     * - Recibe un Authentication request (por ejemplo UsernamePasswordAuthenticationToken)
     * - Prueba provider por provider en orden:
     *   - Si uno autentica, se detiene y regresa Authentication “autenticado”.
     *   - Si falla, intenta con el siguiente.
     *   - Si todos fallan, lanza excepción (bad credentials / connection error, etc.).
     */
    @Bean
    public AuthenticationManager authenticationManager() {
        // Provider que autentica contra Active Directory (UPN)
        var adProvider = activeDirectoryProviderForUPN();

        // Provider que autentica contra LDAP genérico
        var ldapProvider = ldapProvider();

        /**
         * Orden configurable:
         * - Si prefer = LDAP => primero LDAP, luego AD
         * - Si prefer = AD (default) => primero AD, luego LDAP
         *
         * Nota:
         * - Esto NO autentica “a la vez”. Es secuencial con fallback.
         */
        if ("LDAP".equalsIgnoreCase(prefer)) {
            return new ProviderManager(List.of(ldapProvider, adProvider));
        }
        return new ProviderManager(List.of(adProvider, ldapProvider));
    }

    /**
     * Crea un AuthenticationProvider para Active Directory usando UPN.
     *
     * ActiveDirectoryLdapAuthenticationProvider:
     * - Es un provider específico de Spring Security diseñado para AD.
     * - Simplifica el binding y el manejo de particularidades de AD.
     *
     * UPN:
     * - Cuando el usuario se autentica como user@domain
     * - Se corresponde con el atributo LDAP: userPrincipalName
     */
    private ActiveDirectoryLdapAuthenticationProvider activeDirectoryProviderForUPN() {
        // Construye el provider con dominio, url y baseDN
        ActiveDirectoryLdapAuthenticationProvider provider =
                new ActiveDirectoryLdapAuthenticationProvider(adDomain, adUrl, adBaseDn);

        /**
         * setConvertSubErrorCodesToExceptions(true):
         * - AD puede devolver sub-códigos de error específicos (por ejemplo cuenta bloqueada, password expirado, etc.)
         * - Esta opción intenta mapear esos códigos a excepciones más claras de Spring Security.
         */
        provider.setConvertSubErrorCodesToExceptions(true);

        /**
         * setUseAuthenticationRequestCredentials(true):
         * - Indica que debe usar las credenciales tal cual vienen en la request de autenticación.
         * - O sea: el username/password que el usuario escribió.
         */
        provider.setUseAuthenticationRequestCredentials(true);

        /**
         * Filtro de búsqueda del usuario en AD.
         *
         * "(&(objectClass=user)(userPrincipalName={0}))"
         * - objectClass=user asegura que sea un objeto tipo usuario
         * - userPrincipalName={0} busca por UPN (usuario@dominio)
         *
         * {0} se reemplaza por el username que el usuario escriba.
         * Ej:
         * - Username: juan.perez@corp.example.com
         * - Búsqueda: userPrincipalName=juan.perez@corp.example.com
         */
        provider.setSearchFilter("(&(objectClass=user)(userPrincipalName={0}))");

        return provider;
    }

    /**
     * Crea un AuthenticationProvider para LDAP genérico.
     *
     * Este provider se compone de:
     * 1) ContextSource: cómo conectarnos al LDAP
     * 2) Authenticator (BindAuthenticator): cómo validar user/pass (por bind)
     * 3) AuthoritiesPopulator: cómo obtener roles/grupos del LDAP (opcional)
     */
    private LdapAuthenticationProvider ldapProvider() {

        /**
         * ContextSource:
         * - Define la conexión al servidor LDAP (URL + base DN).
         * - Ejemplo final: ldap://localhost:389/dc=example,dc=local
         */
        DefaultSpringSecurityContextSource contextSource =
                new DefaultSpringSecurityContextSource(ldapUrl + "/" + ldapBaseDn);

        /**
         * Credenciales de "manager DN" (cuenta de servicio):
         * - Se usan para que la aplicación se conecte y pueda buscar información en LDAP.
         * - No son las credenciales del usuario final.
         */
        contextSource.setUserDn(ldapManagerDn);
        contextSource.setPassword(ldapManagerPassword);

        /**
         * afterPropertiesSet():
         * - Inicializa el bean y valida que la configuración mínima esté presente.
         * - Prepara el contexto para usarse.
         */
        contextSource.afterPropertiesSet();

        /**
         * BindAuthenticator:
         * - Método de autenticación clásico en LDAP.
         * - Intenta hacer "bind" al LDAP usando el DN del usuario + password.
         * - Si el bind funciona => password válida.
         */
        BindAuthenticator bindAuthenticator = new BindAuthenticator(contextSource);

        /**
         * userDnPatterns:
         * - Define cómo construir el DN del usuario a partir del username.
         * - Ejemplo:
         *   pattern: uid={0},ou=people
         *   baseDn: dc=example,dc=local
         *
         * Si el usuario escribe "juan":
         * DN: uid=juan,ou=people,dc=example,dc=local
         */
        bindAuthenticator.setUserDnPatterns(new String[]{ ldapUserDnPattern });

        /**
         * AuthoritiesPopulator:
         * - Se encarga de "traducir" grupos LDAP a authorities/roles de Spring Security.
         * - Base de búsqueda de grupos: "ou=groups"
         *
         *
         * - Esto es opcional. Si no te importa roles, podrías omitirlo.
         * - Para entornos reales debes ajustar:
         *   - groupSearchBase
         *   - groupSearchFilter (member, uniqueMember, memberUid, etc.)
         */
        DefaultLdapAuthoritiesPopulator authorities =
                new DefaultLdapAuthoritiesPopulator(contextSource, "ou=groups");

        /**
         * setSearchSubtree(true):
         * - Indica que buscará grupos también en sub-OUs dentro de "ou=groups".
         *
         */
        authorities.setSearchSubtree(true);

        /**
         * LdapAuthenticationProvider final:
         * - Usa bindAuthenticator para validar credenciales.
         * - Usa authorities para asignar roles (si encuentra grupos).
         */
        return new LdapAuthenticationProvider(bindAuthenticator, authorities);
    }
}
