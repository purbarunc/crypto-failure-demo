package com.purbarun.crypto.config;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.connector.Connector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class TlsConfig {

    @Value("${tls.http.port:8080}")
    private int httpPort;

    @Value("${server.port:8443}")
    private int httpsPort;

    // Add a plain HTTP connector on port 8080.
    // It serves only to receive HTTP requests and redirect them to HTTPS -- no content is served over HTTP.
    @Bean
    TomcatServletWebServerFactory servletContainer() {
        TomcatServletWebServerFactory tomcat = new TomcatServletWebServerFactory();
        tomcat.addAdditionalConnectors(httpConnector());
        return tomcat;
    }

    private Connector httpConnector() {
        Connector connector = new Connector("org.apache.coyote.http11.Http11NioProtocol");
        connector.setScheme("http");
        connector.setSecure(false);
        connector.setPort(httpPort);
        connector.setRedirectPort(httpsPort);
        return connector;
    }

    // FIX VP-08: Combined filter --
    //   HTTP requests  -> 301 redirect to the same URL on HTTPS port 8443
    //   HTTPS requests -> add HSTS header and continue normally
    @Bean
    Filter tlsEnforcementFilter() {
        return (req, res, chain) -> {
            HttpServletRequest  httpReq = (HttpServletRequest)  req;
            HttpServletResponse httpRes = (HttpServletResponse) res;

            if (!httpReq.isSecure()) {
                // Redirect HTTP -> HTTPS (301 Moved Permanently)
                String host        = httpReq.getServerName();
                String uri         = httpReq.getRequestURI();
                String query       = httpReq.getQueryString();
                String redirectUrl = "https://" + host + ":" + httpsPort + uri
                        + (query != null ? "?" + query : "");
                httpRes.setStatus(HttpServletResponse.SC_MOVED_PERMANENTLY);
                httpRes.setHeader("Location", redirectUrl);
                return;
            }

            // HSTS -- instructs the browser never to use HTTP for this origin again.
            // max-age=31536000 = 1 year. includeSubDomains covers all subdomains.
            httpRes.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
            chain.doFilter(req, res);
        };
    }
}
