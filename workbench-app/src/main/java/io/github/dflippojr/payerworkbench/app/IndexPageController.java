package io.github.dflippojr.payerworkbench.app;

import org.springframework.core.io.ClassPathResource;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/**
 * Serves the page with {@code data-custom-endpoints} on its root element set from
 * {@code workbench.custom-endpoints.enabled}, so its stylesheet can reserve the optional custom-endpoint card and
 * the longer banner wording before any script runs (#441). The attribute drives layout only: what the page says
 * about which payers a run can reach still comes from {@code /api/features} (#298).
 */
@RestController
class IndexPageController {

    static final String MARKER = "data-custom-endpoints=\"false\"";
    /** The page is a few tens of kilobytes; anything near this bound is a packaging mistake. */
    static final int MAX_PAGE_BYTES = 1 << 20;

    private final String page;

    IndexPageController(WorkbenchProperties properties) {
        this.page = render(read(), properties.customEndpoints().enabled());
    }

    @GetMapping(value = {"/", "/index.html"}, produces = MediaType.TEXT_HTML_VALUE)
    ResponseEntity<String> index() {
        return ResponseEntity.ok().contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8)).body(page);
    }

    /** The page with the flag set; fails when the page no longer carries exactly one marker to set. */
    static String render(String html, boolean customEndpoints) {
        int at = html.indexOf(MARKER);
        if (at < 0 || html.indexOf(MARKER, at + 1) >= 0) {
            throw new IllegalStateException("index.html must carry " + MARKER + " exactly once");
        }
        return customEndpoints ? html.replace(MARKER, "data-custom-endpoints=\"true\"") : html;
    }

    private static String read() {
        try (InputStream in = new ClassPathResource("static/index.html").getInputStream()) {
            byte[] bytes = in.readNBytes(MAX_PAGE_BYTES + 1);
            if (bytes.length > MAX_PAGE_BYTES) {
                throw new IllegalStateException("static/index.html is larger than " + MAX_PAGE_BYTES + " bytes");
            }
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("static/index.html is missing from the classpath", e);
        }
    }
}
