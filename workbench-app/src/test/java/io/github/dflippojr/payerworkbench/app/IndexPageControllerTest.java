package io.github.dflippojr.payerworkbench.app;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The page names the custom-endpoint setting on its root element, so its layout can be reserved before scripts run (#441). */
class IndexPageControllerTest {

    private static final String ON = "data-custom-endpoints=\"true\"";
    private static final String OFF = IndexPageController.MARKER;

    @Test
    void setsTheFlagOnlyWhenCustomEndpointsAreOn() {
        String html = "<html lang=\"en\" " + OFF + "><body>" + OFF.length() + "</body></html>";
        assertEquals(html, IndexPageController.render(html, false));
        assertEquals(html.replace(OFF, ON), IndexPageController.render(html, true));
    }

    @Test
    void refusesAPageWithoutExactlyOneMarker() {
        assertThrows(IllegalStateException.class, () -> IndexPageController.render("<html lang=\"en\">", false));
        assertThrows(IllegalStateException.class, () -> IndexPageController.render("<html " + OFF + "><p " + OFF + ">", true));
    }

    static HttpResponse<String> get(int port, String path) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    static void assertPage(HttpResponse<String> response, String flag) {
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("text/html"), response.headers().toString());
        assertTrue(response.body().contains("<html lang=\"en\" " + flag + ">"), response.body().substring(0, 200));
        assertTrue(response.body().contains("id=\"payers\""));
    }

    @Nested
    @SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
    class Default {
        @Value("${local.server.port}")
        int port;

        @Test
        void servesThePageWithCustomEndpointsOff() throws Exception {
            for (String path : new String[] {"/", "/index.html"}) {
                HttpResponse<String> response = get(port, path);
                assertPage(response, OFF);
                assertFalse(response.body().contains(ON));
            }
        }
    }

    @Nested
    @SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "workbench.custom-endpoints.enabled=true")
    class CustomEndpointsOn {
        @Value("${local.server.port}")
        int port;

        @Test
        void servesThePageWithCustomEndpointsOn() throws Exception {
            for (String path : new String[] {"/", "/index.html"}) {
                HttpResponse<String> response = get(port, path);
                assertPage(response, ON);
                assertFalse(response.body().contains(OFF));
            }
        }
    }
}
