package smoke;

import com.agentadmit.AgentAdmitConfig;
import com.agentadmit.AlertsClient;
import com.agentadmit.IntrospectionClient;
import com.agentadmit.TokensClient;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/** A plain-Java app gets the clients and no web server, framework or logging backend. */
class PlainJavaSmokeTest {

    private static boolean present(String name) {
        try {
            Class.forName(name, false, PlainJavaSmokeTest.class.getClassLoader());
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }

    @Test
    void clientsConstructWithoutSpring() {
        AgentAdmitConfig config = new AgentAdmitConfig();
        config.setAppId("app_smoke");
        config.setApiKey("aa_test_smoke");
        assertNotNull(new IntrospectionClient(config));
        assertNotNull(new TokensClient(config));
        assertNotNull(new AlertsClient(config));
    }

    @Test
    void noSpringTomcatOrLogbackOnTheClasspath() {
        assertFalse(present("org.springframework.core.SpringVersion"), "Spring Framework");
        assertFalse(present("org.springframework.boot.SpringApplication"), "Spring Boot");
        assertFalse(present("org.apache.catalina.startup.Tomcat"), "Tomcat");
        assertFalse(present("ch.qos.logback.classic.Logger"), "logback");
        assertFalse(present("org.yaml.snakeyaml.Yaml"), "snakeyaml");
        assertFalse(present("jakarta.servlet.Filter"), "servlet API");
    }
}
