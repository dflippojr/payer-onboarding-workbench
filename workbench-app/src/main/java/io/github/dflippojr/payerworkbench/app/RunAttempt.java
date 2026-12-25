package io.github.dflippojr.payerworkbench.app;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.dflippojr.fhircrdrouter.client.Card;
import io.github.dflippojr.fhircrdrouter.client.CdsHookResponse;
import io.github.dflippojr.fhircrdrouter.client.SystemAction;
import io.github.dflippojr.fhircrdrouter.client.CdsHooksClient;
import io.github.dflippojr.fhircrdrouter.client.CdsServiceDescriptor;
import io.github.dflippojr.fhircrdrouter.client.PayerCallException;
import io.github.dflippojr.fhircrdrouter.client.PayerCallPhase;
import io.github.dflippojr.fhircrdrouter.client.PayerExchange;
import io.github.dflippojr.fhircrdrouter.client.crd.CoverageInformation;
import io.github.dflippojr.fhircrdrouter.core.AuthType;
import io.github.dflippojr.fhircrdrouter.core.ConnectionRecord;
import io.github.dflippojr.fhircrdrouter.core.RouterException;
import io.github.dflippojr.payerworkbench.core.Finding;
import io.github.dflippojr.payerworkbench.core.HookResponse;
import io.github.dflippojr.payerworkbench.core.HttpExchange;
import io.github.dflippojr.payerworkbench.core.JwtClaims;
import io.github.dflippojr.payerworkbench.core.OnboardingRun;
import io.github.dflippojr.payerworkbench.core.RedactedConnection;
import io.github.dflippojr.payerworkbench.core.Redactor;
import io.github.dflippojr.payerworkbench.core.RunObservations;
import io.github.dflippojr.payerworkbench.core.Severity;
import io.github.dflippojr.payerworkbench.core.StepResult;
import io.github.dflippojr.payerworkbench.core.TextLimit;
import io.github.dflippojr.payerworkbench.core.TokenResponseMetadata;
import io.github.dflippojr.payerworkbench.diagnostics.DiagnosticEngine;
import io.github.dflippojr.payerworkbench.diagnostics.DiagnosticsConfig;
import io.github.dflippojr.payerworkbench.diagnostics.DiscoveryServicesCheck;
import io.github.dflippojr.payerworkbench.diagnostics.HookAnswerRules;
import io.github.dflippojr.payerworkbench.samples.PrefetchVariant;
import io.github.dflippojr.payerworkbench.samples.Sample;
import io.github.dflippojr.payerworkbench.samples.SampleCatalog;
import io.github.dflippojr.payerworkbench.samples.SampleMetadata;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.AUTHENTICATE;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.CONNECTION_RECORD_CHECK;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.DIAGNOSTICS;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.DISCOVERY;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.HOOK_REQUEST;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.MAX_CARDS;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.MAX_LIST_ENTRIES;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.MAX_PROBLEMS;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.MAX_VIEWS;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.PARSE_RESPONSE;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.RESOLVE;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.RESPONSE_TOO_LARGE_CHECK;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.STEP_FAILED_CHECK;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.STEP_ORDER;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.TOO_MANY_CARDS_CHECK;
import static io.github.dflippojr.payerworkbench.app.OnboardingRunner.UNREADABLE_SERVICES;
import static io.github.dflippojr.payerworkbench.app.RunRequestValidator.withSuffix;

/**
 * One run's state, passed from step to step: resolve the connection, discover services, authenticate, send the
 * sample hook request, parse the response, then explain what was seen. {@link OnboardingRunner} builds one per run
 * once the request is validated and the payer is held, and calls {@link #run()} once.
 *
 * <p>The first step that fails stops the attempt; the steps after it are recorded as skipped, and diagnostics run on
 * whatever was observed. Every HTTP exchange is recorded through {@link ExchangeRecorder}, so step details never
 * carry a secret.
 */
final class RunAttempt {

    /** What every attempt of one runner shares. */
    record Services(SyntheticPayers payers, SampleCatalog samples, WorkbenchProperties properties, RunMetrics metrics,
                    ObjectMapper mapper) {
    }

    /** Each step's one line keeps the runner's logger name, which the README's logging section shows. */
    private static final Logger LOG = LoggerFactory.getLogger(OnboardingRunner.class);
    /** Converts step details to plain data ({@link #plain}); the defaults RunReport's own converter uses. */
    private static final JsonMapper PLAIN = JsonMapper.builder().build();
    private static final TypeReference<Map<String, Object>> PLAIN_MAP = new TypeReference<>() { };

    private final SyntheticPayers payers;
    private final SampleCatalog samples;
    private final WorkbenchProperties properties;
    private final RunMetrics metrics;
    private final ObjectMapper mapper;
    private final String runId;
    private final RunRequest request;
    private final SampleMetadata sample;
    private final ExchangeRecorder recorder;
    private final List<StepResult> steps = new ArrayList<>();
    private final List<HookResponse> hookResponses = new ArrayList<>();
    private final InMemoryCredentials credentials;
    /** The user-supplied connection, or null when the run resolves a synthetic payer's stored one. */
    private final ConnectionRecord custom;
    private final boolean recordMetrics;
    private ConnectionRecord record;
    private HttpExchange discovery;
    private String serviceId;
    private Set<String> prefetchKeys = Set.of();
    private TokenResponseMetadata tokenResponse;
    private CdsHookResponse response;
    private RuntimeException callFailure;
    private final CdsHooksClient client;
    private Object jwtHeader;
    private Object jwtPayload;
    private JwtClaims clientJwt;
    private JwtClaims clientAssertion;
    /** The hook response's card count when it passed {@link OnboardingRunner#MAX_CARDS}; otherwise 0. */
    private int tooManyCards;

    RunAttempt(Services services, String runId, RunRequest request, SampleMetadata sample, HttpClient http,
               InMemoryCredentials credentials, ConnectionRecord custom, boolean recordMetrics) {
        this.payers = services.payers();
        this.samples = services.samples();
        this.properties = services.properties();
        this.metrics = services.metrics();
        this.mapper = services.mapper();
        this.recordMetrics = recordMetrics;
        this.recorder = new ExchangeRecorder(runId);
        this.credentials = credentials;
        this.custom = custom;
        HttpClient limited = new ResponseLimitClient(http, properties.maxResponseBytes(),
                properties.maxResponseJsonValues(), properties.requestTimeout());
        this.client = new CdsHooksClient(new JwtObservingClient(new RequestIdClient(limited, runId),
                this::observeAssertion, this::observeBearer),
                credentials, null, properties.requestTimeout(), Duration.ofSeconds(5), recorder);
        this.runId = runId;
        this.request = request;
        this.sample = sample;
    }

    OnboardingRun run() {
        boolean ok = step(RESOLVE, this::resolve)
                && step(DISCOVERY, this::discover)
                && step(AUTHENTICATE, this::authenticate)
                && step(HOOK_REQUEST, this::sendHook)
                && step(PARSE_RESPONSE, this::parse);
        for (String id : ok ? List.<String>of() : STEP_ORDER.subList(steps.size(), STEP_ORDER.size())) {
            add(new StepResult(id, Instant.now(), Duration.ZERO, false,
                    "Skipped: an earlier step failed",
                    Map.of("status", "skipped")));
        }
        List<Finding> findings = new ArrayList<>();
        step(DIAGNOSTICS, details -> {
            findings.addAll(diagnose());
            details.put("counts", counts(findings));
            long fails = findings.stream().filter(f -> f.severity() == Severity.FAIL).count();
            return new Outcome(fails == 0, fails == 0
                    ? "No failures across " + findings.size() + " findings"
                    : fails + " failing check" + (fails == 1 ? "" : "s") + " out of " + findings.size() + " findings");
        });
        OnboardingRun run = new OnboardingRun(runId, request.payerId(), request.environment(), steps, findings);
        if (recordMetrics) {
            metrics.record(run, recorder.events());
        }
        return run;
    }

    // ---- steps ----

    private Outcome resolve(Map<String, Object> details) {
        Optional<ConnectionRecord> stored = custom != null ? Optional.of(custom) : payers.store()
                .findByPayerIdAndEnvironment(request.payerId(), request.environment());
        if (stored.isEmpty()) {
            return Outcome.fail("No connection record for " + request.payerId() + " in "
                    + request.environment() + "; only SANDBOX is configured for the synthetic payers");
        }
        RunRequest.ConnectionOverrides edits = request.connection();
        Map<String, String> applied = new LinkedHashMap<>();
        ConnectionRecord.Builder builder = copy(stored.get());
        if (isSet(edits.baseUrlSuffix())) {
            String baseUrl = withSuffix(stored.get().baseUrl(), edits.baseUrlSuffix());
            builder.baseUrl(baseUrl);
            applied.put("baseUrl", baseUrl);
        }
        if (isSet(edits.igVersion())) {
            builder.igVersion(edits.igVersion().trim());
            applied.put("igVersion", edits.igVersion().trim());
        }
        if (isSet(edits.clientId())) {
            builder.clientId(edits.clientId().trim());
            applied.put("clientId", edits.clientId().trim());
        }
        record = builder.build();
        AuditContext audit = AuditContext.current();
        if (audit != null) {
            audit.authType = record.authType();
            audit.overrides = applied.keySet().stream().map(io.github.dflippojr.payerworkbench.core.AuditEvent.OverrideField::valueOf).toList();
        }
        details.put("connection", RedactedConnection.of(record));
        details.put("edited", applied);
        details.put("credential", record.authType() == AuthType.NONE ? "none (no authentication)"
                : credentials.peek(record.credentialRef()).isPresent()
                ? "present in the in-memory credential store (value never shown)" : "missing");
        return Outcome.pass("Resolved " + record.displayName() + " (" + record.environment() + ", "
                + record.authType() + ")" + (applied.isEmpty() ? "" : "; edited: " + String.join(", ", applied.keySet())));
    }

    private Outcome discover(Map<String, Object> details) {
        List<CdsServiceDescriptor> services;
        try {
            // Both synthetic payers advertise public discovery. Preserve that
            // contract while sending the request through the same SDK client.
            services = client.discoverServices(copy(record).authType(AuthType.NONE).build());
        } catch (PayerCallException e) {
            return callFailed("Discovery", e);
        } catch (RouterException e) {
            // The payer answered, but the SDK could not read the body. Its message names neither the
            // entry nor the field, so say what the response shows instead.
            callFailure = e;
            services = null;
        } catch (IllegalArgumentException e) {
            // The SDK builds the URL before it sends anything, so no exchange exists to explain this.
            callFailure = e;
            return Outcome.fail("Discovery could not build its request URL: " + e.getMessage());
        } finally {
            List<PayerExchange> events = recorder.events(PayerCallPhase.DISCOVERY);
            if (!events.isEmpty()) {
                discovery = ExchangeRecorder.adapt(events.getLast());
            }
            details.put("exchanges", exchangeViews(PayerCallPhase.DISCOVERY));
        }
        // The SDK maps a null entry to null rather than rejecting it.
        if (services == null || services.stream().anyMatch(Objects::isNull)) {
            return Outcome.fail(unreadableDiscovery());
        }
        List<Map<String, Object>> listed = new ArrayList<>();
        CdsServiceDescriptor first = null;
        for (CdsServiceDescriptor service : services) {
            if (listed.size() < MAX_VIEWS) {
                Map<String, Object> view = new LinkedHashMap<>();
                view.put("id", TextLimit.cut(service.id()));
                view.put("hook", TextLimit.cut(service.hook()));
                List<String> keys = service.prefetch().keySet().stream().sorted().limit(MAX_LIST_ENTRIES)
                        .map(TextLimit::cut).toList();
                view.put("prefetchKeys", keys);
                putNotShown(view, "prefetchKeysNotShown", service.prefetch().size() - keys.size());
                listed.add(view);
            }
            if (first == null && sample.hook().equals(service.hook())) {
                first = service;
            }
        }
        details.put("services", listed);
        putNotShown(details, "servicesNotShown", services.size() - listed.size());
        if (first == null) {
            return Outcome.fail("The payer advertises no " + sample.hook() + " service, which sample "
                    + sample.id() + " needs");
        }
        // The first service for the hook is the one called, as discovery.services judges it. The SDK turns a
        // number or boolean id into a string, so the document decides whether there is an id.
        if (first.id() == null || firstServiceHasNoId(discoveryDocument())) {
            return Outcome.fail(noServiceId());
        }
        serviceId = first.id();
        prefetchKeys = first.prefetch().keySet();
        details.put("selectedService", TextLimit.cut(serviceId));
        if (!DiscoveryServicesCheck.isUrlSafeServiceId(serviceId)) {
            return Outcome.fail("The payer advertises service id '" + TextLimit.cut(serviceId) + "' for "
                    + sample.hook() + ", which cannot be used in a URL; it must be URL-safe");
        }
        if (serviceId.length() > TextLimit.MAX_CHARS) {
            return Outcome.fail("The payer advertises a service id of " + serviceId.length() + " characters for "
                    + sample.hook() + ", longer than the " + TextLimit.MAX_CHARS + " the workbench puts in a URL");
        }
        return Outcome.pass("Found " + services.size() + " services; " + sample.hook() + " is served by " + serviceId);
    }

    /** The discovery body as the payer sent it; {@code discovery} is redacted, which can break its JSON. */
    private JsonNode discoveryDocument() {
        List<PayerExchange> events = recorder.events(PayerCallPhase.DISCOVERY);
        return events.isEmpty() ? null : readJson(events.getLast().responseBody());
    }

    private String noServiceId() {
        return "The payer's " + sample.hook() + " service has no id";
    }

    /** Whether the discovery document lists a service for the hook first whose id is missing or not a string. */
    private boolean firstServiceHasNoId(JsonNode json) {
        return json != null && DiscoveryServicesCheck.firstService(json.path("services"), sample.hook())
                .filter(service -> DiscoveryServicesCheck.stringId(service) == null).isPresent();
    }

    private String unreadableDiscovery() {
        JsonNode json = discoveryDocument();
        if (json == null) {
            return "The payer's discovery response is not JSON the client library can read";
        }
        for (JsonNode service : json.path("services")) {
            if (!service.isObject()) {
                return UNREADABLE_SERVICES;
            }
        }
        // The library rejects an object or array id, and the discovery.services finding names it as missing.
        if (firstServiceHasNoId(json)) {
            return noServiceId();
        }
        return "The client library could not read the payer's discovery document: a service's hook, id, title "
                + "or description is not a string, or its prefetch is not an object of query strings";
    }

    private Outcome authenticate(Map<String, Object> details) {
        details.put("authType", record.authType().name());
        invokeHook();
        if (record.authType() == AuthType.NONE) {
            // Nothing to obtain or sign. The hook-request step reports the payer's
            // answer, so a payer that does want credentials fails there.
            return Outcome.pass("No authentication configured; the hook call is sent without credentials");
        }
        if (record.authType() == AuthType.CDS_HOOKS_JWT) {
            details.put("jwtHeader", jwtHeader);
            details.put("jwtClaims", jwtPayload);
            details.put("requestUrl", serviceUrl());
            details.put("audMatchesRequestUrl", clientJwt != null && clientJwt.aud().contains(serviceUrl()));
            return clientJwt == null ? Outcome.fail("The SDK could not sign the client JWT")
                    : Outcome.pass("Signed a CDS Hooks client JWT as " + record.clientId() + " (kid " + record.keyId()
                            + ") for aud " + serviceUrl());
        }
        if (clientAssertion != null) {
            details.put("clientAssertionClaims", clientAssertion);
        }
        return clientCredentials(details);
    }

    private void invokeHook() {
        PrefetchVariant variant = prefetchKeys.contains("coverageBundle") ? PrefetchVariant.PAYER_B : PrefetchVariant.STANDARD;
        Sample loaded = samples.load(sample.id(), variant).withNewHookInstance();
        // Authentication is lazy in the SDK. Invoke once and project its
        // TOKEN and HOOK events into their separate timeline steps below.
        try {
            response = client.callHook(record, serviceId, loaded.request());
        } catch (RuntimeException e) {
            // IllegalArgumentException: the SDK could not build the request URL, so nothing was sent.
            // Anything else may come from reading an answered response, such as the NullPointerException
            // a null card raises (#208); the recorded exchange below still goes to the later steps.
            callFailure = e;
        }
        List<PayerExchange> hooks = recorder.events(PayerCallPhase.HOOK);
        if (!hooks.isEmpty()) {
            hookResponses.add(new HookResponse(serviceId, sample.hook(), sample.id(),
                    ExchangeRecorder.adapt(hooks.getLast()), clientJwt));
        }
    }

    private Outcome clientCredentials(Map<String, Object> details) {
        List<PayerExchange> tokens = recorder.events(PayerCallPhase.TOKEN);
        details.put("exchanges", exchangeViews(PayerCallPhase.TOKEN));
        if (tokens.isEmpty()) {
            return Outcome.fail("The SDK could not authenticate: " + failureMessage());
        }
        PayerExchange last = tokens.getLast();
        // The listener intentionally omits access_token. A HOOK event proves
        // the SDK accepted the token, without exposing its value here.
        boolean accepted = !hookResponses.isEmpty();
        tokenResponse = tokenMetadata(last, accepted);
        details.put("token", Map.of("accessTokenPresent", accepted,
                "tokenType", String.valueOf(tokenResponse.tokenType()),
                "expiresInSeconds", String.valueOf(tokenResponse.expiresInSeconds())));
        if (callFailure instanceof PayerCallException e && e.phase() == PayerCallPhase.TOKEN) {
            return callFailed("Token request", e);
        }
        return accepted ? Outcome.pass("Got " + tokenKind(tokenResponse.tokenType()) + " for client "
                + record.clientId() + " (" + (tokenResponse.expiresInSeconds() == null ? "no usable expires_in"
                        : "expires in " + tokenResponse.expiresInSeconds() + " s") + "; value hidden)")
                : Outcome.fail("The SDK could not authenticate: " + failureMessage());
    }

    /** The token as the Authenticate summary names it: its type, or that the response named none (#218). */
    private static String tokenKind(String tokenType) {
        return tokenType == null || tokenType.isBlank() ? "an access token with no token_type"
                : "a " + tokenType + " access token";
    }

    private TokenResponseMetadata tokenMetadata(PayerExchange event, boolean accepted) {
        JsonNode json = Optional.ofNullable(readJson(event.responseBody())).orElseGet(mapper::createObjectNode);
        JsonNode error = callFailure instanceof PayerCallException e && e.phase() == PayerCallPhase.TOKEN
                ? readJson(e.responseBody()) : null;
        String scope = text(json, "scope");
        List<String> scopes = new ArrayList<>();
        int notShown = 0;
        // Walk the scope instead of splitting it: a 4 MiB "a a a ..." would make two million strings.
        for (int start = 0; scope != null && start < scope.length(); ) {
            int end = scope.indexOf(' ', start);
            end = end < 0 ? scope.length() : end;
            if (end > start && scopes.size() < TokenResponseMetadata.MAX_SCOPES) {
                scopes.add(TextLimit.cut(scope.substring(start, Math.min(end, start + TextLimit.MAX_CHARS + 1))));
            } else if (end > start) {
                notShown++;
            }
            start = end + 1;
        }
        JsonNode expiresIn = json.hasNonNull("expires_in") ? json.get("expires_in") : null;
        return new TokenResponseMetadata(accepted, text(json, "token_type"), ExpiresIn.seconds(expiresIn),
                expiresIn == null ? null : expiresIn.toString(),
                scopes, notShown, text(error, "error"), text(error, "error_description"));
    }

    /** Only the token request's client_assertion is the SMART client's own JWT. */
    private void observeAssertion(String jwt) {
        String[] parts = jwt.split("\\.");
        if (record != null && parts.length == 3 && record.authType() == AuthType.OAUTH2_PRIVATE_KEY_JWT) {
            clientAssertion = claimsOf(parts[0], parts[1]);
        }
    }

    /** For SMART the Bearer value is the payer's access token, so only CDS Hooks JWT reads it. */
    private void observeBearer(String jwt) {
        String[] parts = jwt.split("\\.");
        if (record != null && parts.length == 3 && record.authType() == AuthType.CDS_HOOKS_JWT) {
            jwtHeader = decode(parts[0]);
            jwtPayload = decode(parts[1]);
            clientJwt = claimsOf(parts[0], parts[1]);
        }
    }

    private Outcome sendHook(Map<String, Object> details) {
        details.put("sample", sample.id());
        details.put("prefetchVariant", prefetchKeys.contains("coverageBundle") ? "PAYER_B" : "STANDARD");
        details.put("exchanges", exchangeViews(PayerCallPhase.HOOK));
        if (callFailure instanceof PayerCallException e) {
            return callFailed("Hook call to " + serviceId, e);
        }
        if (hookResponses.isEmpty()) {
            return Outcome.fail(failureMessage());
        }
        HttpExchange exchange = hookResponses.getLast().exchange();
        return Outcome.pass("HTTP " + exchange.status() + " from " + serviceId + " in "
                + exchange.latency().toMillis() + " ms");
    }

    /** Names a {@code field} that is not a list of objects, such as "card 1 is not a JSON object". */
    private static String listProblem(JsonNode json, String field, String name) {
        JsonNode list = json.path(field);
        if (!list.isArray()) {
            return list.isMissingNode() || list.isNull() ? null : field + " is not an array";
        }
        for (int i = 0; i < list.size(); i++) {
            if (!list.get(i).isObject()) {
                return name + " " + (i + 1) + " is not a JSON object";
            }
        }
        return null;
    }

    private String failureMessage() {
        if (callFailure == null) {
            return "No HTTP exchange observed";
        }
        return callFailure.getMessage() == null ? callFailure.getClass().getSimpleName() : callFailure.getMessage();
    }

    private List<ExchangeView> exchangeViews(PayerCallPhase phase) {
        return recorder.events(phase).stream().map(ExchangeRecorder::adapt).map(ExchangeView::of).toList();
    }

    private Outcome callFailed(String what, PayerCallException failure) {
        ResponseTooLargeException tooLarge = ResponseTooLargeException.in(failure);
        if (tooLarge != null && tooLarge.measure() == ResponseTooLargeException.Measure.JSON_VALUES) {
            return Outcome.fail(what + " got HTTP " + tooLarge.statusCode() + ", but the response holds more than "
                    + tooLarge.describeLimit() + ", so the workbench did not parse it");
        }
        if (tooLarge != null) {
            return Outcome.fail(what + " got HTTP " + tooLarge.statusCode() + ", but the response exceeded the "
                    + tooLarge.describeLimit() + " limit, so the workbench stopped reading it");
        }
        return Outcome.fail(failure.statusCode().isPresent()
                ? what + " returned HTTP " + failure.statusCode().getAsInt()
                : what + " got no response: " + failure.getMessage());
    }

    private Outcome parse(Map<String, Object> details) {
        HttpExchange exchange = hookResponses.getLast().exchange();
        if (maskedWhole(exchange)) {
            return parseMasked(details);
        }
        JsonNode json = readJson(exchange.responseBody());
        if (json == null || !json.isObject()) {
            return Outcome.fail("The hook response is not a JSON object");
        }
        if (!json.path("cards").isArray()) {
            return Outcome.fail("The hook response has no cards array");
        }
        String problem = Optional.ofNullable(listProblem(json, "cards", "card"))
                .orElseGet(() -> listProblem(json, "systemActions", "system action"));
        if (problem != null) {
            return Outcome.fail("The hook response's " + problem);
        }
        if (response == null) {
            return Outcome.fail("The client library could not read the response: " + failureMessage());
        }
        List<Card> cards = response.cards();
        List<SystemAction> actions = response.systemActions();
        List<CoverageInformation> coverageInformation = response.coverageInformation();
        // The SDK's parsed response is the largest thing a run holds, and no later step reads it.
        response = null;
        if (cards.size() > MAX_CARDS) {
            return tooManyCards(cards.size(), details);
        }
        List<Map<String, Object>> cardViews = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        int lacking = 0;
        for (int i = 0; i < cards.size(); i++) {
            Card card = cards.get(i);
            if (i < MAX_VIEWS) {
                Map<String, Object> view = new LinkedHashMap<>();
                view.put("summary", TextLimit.cut(card.summary()));
                view.put("indicator", TextLimit.cut(card.indicator()));
                view.put("source", card.source() == null ? null : TextLimit.cut(card.source().label()));
                cardViews.add(view);
            }
            if ((card.summary() == null || card.indicator() == null || card.source() == null
                    || card.source().label() == null) && lacking++ < MAX_PROBLEMS) {
                problems.add("card " + (i + 1) + " lacks " + missingCardFields(card));
            }
        }
        if (lacking > problems.size()) {
            problems.add("and " + (lacking - problems.size()) + " more cards lack fields");
        }
        List<Map<String, Object>> coverage = new ArrayList<>();
        for (CoverageInformation info : coverageInformation.subList(0, Math.min(MAX_VIEWS, coverageInformation.size()))) {
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("resource", TextLimit.cut(info.resourceReference()));
            view.put("covered", TextLimit.cut(info.covered()));
            view.put("paNeeded", TextLimit.cut(info.paNeeded()));
            List<String> docNeeded = info.docNeeded() == null ? null : info.docNeeded().stream()
                    .limit(MAX_LIST_ENTRIES).map(TextLimit::cut).toList();
            view.put("docNeeded", docNeeded);
            if (docNeeded != null) {
                putNotShown(view, "docNeededNotShown", info.docNeeded().size() - docNeeded.size());
            }
            coverage.add(view);
        }
        details.put("cards", cardViews);
        putNotShown(details, "cardsNotShown", cards.size() - cardViews.size());
        details.put("systemActions", actions.size());
        details.put("coverageInformation", coverage);
        putNotShown(details, "coverageInformationNotShown", coverageInformation.size() - coverage.size());
        if (!problems.isEmpty()) {
            return Outcome.fail("Parsed " + cards.size() + " cards, but " + String.join("; ", problems));
        }
        String masked = brokenByMaskedDiscovery();
        if (masked != null) {
            return Outcome.fail(masked);
        }
        return Outcome.pass("Parsed " + cards.size() + " cards, " + actions.size() + " system actions and "
                + coverageInformation.size() + " coverage-information entries");
    }

    /**
     * What the payer's answers break that no check can read because the discovery answer was masked whole, or null: the
     * rules read both as the payer sent them, and only check ids are shown.
     */
    private String brokenByMaskedDiscovery() {
        if (!maskedWhole(discovery)) {
            return null;
        }
        JsonNode answer = readJson(recorder.events(PayerCallPhase.HOOK).getLast().responseBody());
        List<String> broken = rules(() -> HookAnswerRules.brokenByMaskedDiscovery(answer, discovery, discoveryDocument(),
                record.igVersion()));
        if (broken == null) {
            return "The rules for the discovery answer could not be applied; its text was masked, so the reason is not shown";
        }
        return broken.isEmpty() ? null : "The payer's answers break the rules of " + String.join(", ", broken)
                + "; the text of the discovery answer was masked, so the problems are not shown";
    }

    /** Whether nothing is left of the answer as it was recorded. */
    private static boolean maskedWhole(HttpExchange recorded) {
        return recorded != null && recorded.responseBody() != null
                && recorded.responseBody().strip().equals(Redactor.MASK);
    }

    private Outcome tooManyCards(int count, Map<String, Object> details) {
        tooManyCards = count;
        details.put("cardCount", count);
        return Outcome.fail("The hook response has " + count + " cards, more than the "
                + MAX_CARDS + " the workbench reads one by one");
    }

    /**
     * Judges a hook answer whose recorded copy was masked whole by the body as the payer sent it. No check can read
     * the copy, so the rules they would FAIL it for are asked here. Only counts and check ids are shown, no text of the
     * answer and no message of the client library, which can quote it.
     */
    private Outcome parseMasked(Map<String, Object> details) {
        CdsHookResponse parsed = response;
        response = null;
        JsonNode json = readJson(recorder.events(PayerCallPhase.HOOK).getLast().responseBody());
        if (json == null || !json.isObject()) {
            return Outcome.fail("The hook response is not a JSON object");
        }
        int cards = json.path("cards").isArray() ? json.path("cards").size() : 0;
        if (cards > MAX_CARDS) {
            return tooManyCards(cards, details);
        }
        List<String> broken = brokenRules(json, discovery, discoveryDocument(), record.igVersion());
        if (broken == null) {
            return Outcome.fail("The rules for the hook response could not be applied; its text was masked, so the "
                    + "reason is not shown");
        }
        if (!broken.isEmpty()) {
            return Outcome.fail("The payer's answer breaks the rules of " + String.join(", ", broken)
                    + "; its text was masked, so the problems are not shown");
        }
        if (parsed == null) {
            return Outcome.fail("The client library could not read the hook response; its text was masked, so the "
                    + "reason is not shown");
        }
        details.put("cardCount", cards);
        details.put("systemActions", parsed.systemActions().size());
        return Outcome.pass("Parsed " + cards + " cards and " + parsed.systemActions().size()
                + " system actions; the text of the response was masked, so it is not shown");
    }

    /** The checks an original answer breaks, or null when they failed: their exception could quote it. */
    static List<String> brokenRules(JsonNode answer, HttpExchange recorded, JsonNode discovery, String igVersion) {
        return rules(() -> HookAnswerRules.brokenBy(answer, recorded, discovery, igVersion));
    }

    /** What {@code rules} give, or null when they failed: their exception could quote an original answer. */
    private static List<String> rules(Supplier<List<String>> rules) {
        try {
            return rules.get();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private List<Finding> diagnose() {
        RunObservations.Builder obs = RunObservations.builder(record != null
                ? RedactedConnection.of(record)
                : new RedactedConnection(request.payerId(), null, request.environment(), null, null, null, null,
                        null, null, null, List.of(), false, false, null, null));
        // Retry attempts remain visible in the timeline. Diagnose the final
        // hook outcome once so a recovered 401 cannot produce a false FAIL.
        recorder.events(PayerCallPhase.DISCOVERY).stream().map(ExchangeRecorder::adapt).forEach(obs::exchange);
        recorder.events(PayerCallPhase.TOKEN).stream().map(ExchangeRecorder::adapt).forEach(obs::exchange);
        hookResponses.forEach(h -> obs.exchange(h.exchange()));
        obs.discovery(discovery).tokenResponse(tokenResponse).clientAssertion(clientAssertion);
        hookResponses.forEach(obs::hookResponse);
        DiagnosticsConfig defaults = DiagnosticsConfig.defaults();
        DiagnosticsConfig config = new DiagnosticsConfig(Set.of(sample.hook()), properties.latencyWarn(),
                properties.latencyFail(), defaults.clockSkewTolerance());
        List<Finding> findings = new ArrayList<>(new DiagnosticEngine(config).run(obs.build()));
        findings.addAll(workbenchFindings());
        if (findings.stream().noneMatch(f -> f.severity() == Severity.FAIL)) {
            brokenStepFinding().ifPresent(findings::add);
        }
        findings.sort(Comparator.comparing(Finding::severity).reversed());
        return findings;
    }

    /**
     * What the engine can't see: a run that never found a connection record, so
     * nothing was sent.
     */
    private List<Finding> workbenchFindings() {
        List<Finding> findings = new ArrayList<>();
        if (record == null) {
            findings.add(new Finding(CONNECTION_RECORD_CHECK, Severity.FAIL, "No connection record for this environment",
                    "The directory has no ConnectionRecord for " + request.payerId() + " in "
                            + request.environment() + ", so the router would not know where to send hook "
                            + "calls or how to authenticate. Nothing was sent to the payer.",
                    "payerId: " + request.payerId() + "\nenvironment: " + request.environment(),
                    "Add a ConnectionRecord for this payer and environment (base URL, auth type, client id "
                            + "and a credential reference), or pick an environment that has one."));
        }
        recorder.events().stream()
                .filter(e -> ResponseTooLargeException.in(e.error()) != null)
                .findFirst()
                .ifPresent(e -> findings.add(responseTooLarge(e, ResponseTooLargeException.in(e.error()))));
        if (tooManyCards > 0) {
            findings.add(new Finding(TOO_MANY_CARDS_CHECK, Severity.FAIL, "Hook response holds " + tooManyCards + " cards",
                    "The payer answered the hook call with " + tooManyCards + " cards. A CDS Hooks response "
                            + "carries a few cards for the clinician to read, so past " + MAX_CARDS + " the "
                            + "workbench stops instead of reading each card.",
                    "service: " + serviceId + "\ncards: " + tooManyCards + "\nlimit: " + MAX_CARDS,
                    "Ask the payer to return only the cards that matter for this order, or to merge "
                            + "repeated cards into one."));
        }
        return findings;
    }

    private Finding responseTooLarge(PayerExchange exchange, ResponseTooLargeException tooLarge) {
        String limit = tooLarge.describeLimit();
        String call = exchange.phase().name().toLowerCase(Locale.ROOT);
        if (tooLarge.measure() == ResponseTooLargeException.Measure.JSON_VALUES) {
            return new Finding(RESPONSE_TOO_LARGE_CHECK, Severity.FAIL, "Response holds more than " + limit,
                    "The payer answered the " + call + " call with a body of more than " + limit + " ("
                            + tooLarge.setting() + "), so the workbench did not parse it. Building that many "
                            + "objects can exhaust a client's memory even when the body is small in bytes, "
                            + "as with a long array of empty cards.",
                    exchange.method() + " " + exchange.uri() + "\nstatus: " + tooLarge.statusCode()
                            + "\nbytes: " + tooLarge.bytesRead() + "\nlimit: " + limit,
                    "Return fewer entries: drop repeated cards, actions or services. If the size is expected, "
                            + "start the workbench with a larger " + tooLarge.setting() + ".");
        }
        return new Finding(RESPONSE_TOO_LARGE_CHECK, Severity.FAIL, "Response larger than the " + limit + " limit",
                "The payer answered the " + call
                        + " call, but its body ran past " + limit + " (workbench.max-response-bytes), so the "
                        + "workbench stopped reading it and kept only the first " + limit + ". A CDS Hooks "
                        + "client would also have to read and parse the whole body before it could show a card.",
                exchange.method() + " " + exchange.uri() + "\nstatus: " + tooLarge.statusCode()
                        + "\nbytes received before stopping: " + tooLarge.bytesRead()
                        + "\nlimit: " + tooLarge.limit() + " bytes",
                "Return a smaller response: drop padding, debug output or large embedded resources. If the "
                        + "size is expected, start the workbench with a larger workbench.max-response-bytes.");
    }

    /**
     * A step that failed without leaving evidence any check could read, such as a request the SDK
     * could not build. Without this the report would say FAIL with an empty Findings section.
     */
    private Optional<Finding> brokenStepFinding() {
        return steps.stream().filter(s -> !s.ok() && !DIAGNOSTICS.equals(s.stepId())).findFirst().map(step ->
                answered(step)
                        ? new Finding(STEP_FAILED_CHECK, Severity.FAIL,
                                RunVerdict.title(step.stepId()) + " failed after the payer answered",
                                "The payer answered this step, but the run stopped here and no check that reads "
                                        + "payer responses named the cause.",
                                "step: " + RunVerdict.title(step.stepId()) + "\nsummary: " + step.summary(),
                                "Fix what the summary names and run again. The details of the step that made the "
                                        + "call show the payer's response.")
                        : new Finding(STEP_FAILED_CHECK, Severity.FAIL,
                                RunVerdict.title(step.stepId()) + " failed with no payer response to diagnose",
                                "The run stopped at this step before the payer answered, so none of the checks "
                                        + "that read payer responses had anything to say.",
                                "step: " + RunVerdict.title(step.stepId()) + "\nsummary: " + step.summary(),
                                "Fix what the summary names and run again. The step's details show what was "
                                        + "attempted."));
    }

    /** Whether the payer answered the step's call; Parse response makes none and runs only on a hook answer. */
    private static boolean answered(StepResult step) {
        if (PARSE_RESPONSE.equals(step.stepId())) {
            return true;
        }
        // Step details are plain data (#377): each exchange is the map an ExchangeView converts to.
        return step.details().get("exchanges") instanceof List<?> exchanges && exchanges.stream()
                .anyMatch(e -> e instanceof Map<?, ?> view && view.get("status") instanceof Number status
                        && status.intValue() != HttpExchange.NO_RESPONSE);
    }

    // ---- helpers ----

    private boolean step(String id, StepBody body) {
        Instant startedAt = Instant.now();
        long start = System.nanoTime();
        Map<String, Object> details = new LinkedHashMap<>();
        Outcome outcome;
        try {
            outcome = body.run(details);
        } catch (RuntimeException e) {
            outcome = Outcome.fail("Unexpected error: " + e.getClass().getSimpleName() + ": " + e.getMessage());
        }
        Duration elapsed = Duration.ofNanos(System.nanoTime() - start);
        PayerCallPhase phase = switch (id) {
            case AUTHENTICATE -> PayerCallPhase.TOKEN;
            case HOOK_REQUEST -> PayerCallPhase.HOOK;
            default -> null;
        };
        if (phase != null) {
            List<PayerExchange> events = recorder.events(phase);
            elapsed = events.stream().map(PayerExchange::elapsed).reduce(Duration.ZERO, Duration::plus);
            if (!events.isEmpty()) {
                startedAt = events.getFirst().startedAt();
            }
        }
        details.put("status", outcome.ok() ? "passed" : "failed");
        add(new StepResult(id, startedAt, elapsed, outcome.ok(), outcome.summary(), plain(details)));
        return outcome.ok();
    }

    /**
     * {@code details} as the JSON-shaped plain data a {@link StepResult} takes (#377): converted by Jackson, as the
     * report ({@link RunReport}) and the API write them, so a record (a {@link RedactedConnection}, an
     * {@link ExchangeView}, a {@code JwtClaims}) becomes a map of its properties, an enum and an enum map key their
     * names, and an instant its ISO-8601 text.
     */
    static Map<String, Object> plain(Map<String, Object> details) {
        return PLAIN.convertValue(details, PLAIN_MAP);
    }

    /** Keeps a step and logs its one structured line; the summary and details stay out of the log. */
    private void add(StepResult step) {
        steps.add(step);
        LOG.info("step runId={} payer={} step={} status={} ms={}", runId, request.payerId(), step.stepId(),
                step.details().get("status"), step.elapsed().toMillis());
    }

    private String serviceUrl() {
        String base = record.baseUrl();
        return (base.endsWith("/") ? base.substring(0, base.length() - 1) : base) + "/cds-services/" + serviceId;
    }

    @FunctionalInterface
    private interface StepBody {
        Outcome run(Map<String, Object> details);
    }

    private record Outcome(boolean ok, String summary) {
        static Outcome pass(String summary) {
            return new Outcome(true, summary);
        }

        static Outcome fail(String summary) {
            return new Outcome(false, summary);
        }
    }

    /** Records how many entries of a list were left out of a step's details, when any were. */
    private static void putNotShown(Map<String, Object> details, String key, int count) {
        if (count > 0) {
            details.put(key, count);
        }
    }

    private static Map<Severity, Long> counts(List<Finding> findings) {
        Map<Severity, Long> counts = new EnumMap<>(Severity.class);
        for (Severity severity : Severity.values()) {
            counts.put(severity, findings.stream().filter(f -> f.severity() == severity).count());
        }
        return counts;
    }

    private static String missingCardFields(Card card) {
        List<String> missing = new ArrayList<>();
        if (card.summary() == null) {
            missing.add("summary");
        }
        if (card.indicator() == null) {
            missing.add("indicator");
        }
        if (card.source() == null || card.source().label() == null) {
            missing.add("source.label");
        }
        return String.join(", ", missing);
    }

    private JsonNode readJson(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return mapper.readTree(body);
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    /**
     * The non-secret claims of a compact JWT, from its encoded header and payload.
     * The token and its signature are never kept.
     */
    private JwtClaims claimsOf(String header, String payload) {
        try {
            JsonNode h = mapper.readTree(Base64.getUrlDecoder().decode(header));
            JsonNode p = mapper.readTree(Base64.getUrlDecoder().decode(payload));
            List<String> aud = new ArrayList<>();
            if (p.path("aud").isArray()) {
                p.get("aud").forEach(a -> aud.add(a.asText()));
            } else if (p.hasNonNull("aud")) {
                aud.add(p.get("aud").asText());
            }
            return new JwtClaims(text(p, "iss"), aud, epochSeconds(p, "exp"), epochSeconds(p, "iat"), text(p, "jti"),
                    text(h, "kid"), text(p, "sub"));
        } catch (java.io.IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /** A NumericDate claim, or null when it is missing, not a number or beyond the seconds an Instant holds (#266). */
    static Instant epochSeconds(JsonNode json, String field) {
        long seconds = json.path(field).canConvertToLong() ? json.get(field).asLong() : Long.MIN_VALUE;
        return seconds >= Instant.MIN.getEpochSecond() && seconds <= Instant.MAX.getEpochSecond()
                ? Instant.ofEpochSecond(seconds) : null;
    }

    private Object decode(String base64url) {
        try {
            return mapper.convertValue(mapper.readTree(Base64.getUrlDecoder().decode(base64url)), Map.class);
        } catch (java.io.IOException | IllegalArgumentException e) {
            return null;
        }
    }

    private static String text(JsonNode json, String field) {
        return json != null && json.hasNonNull(field) ? json.get(field).asText() : null;
    }

    private static boolean isSet(String value) {
        return value != null && !value.isBlank();
    }

    private static ConnectionRecord.Builder copy(ConnectionRecord r) {
        return ConnectionRecord.builder()
                .payerId(r.payerId())
                .displayName(r.displayName())
                .environment(r.environment())
                .baseUrl(r.baseUrl())
                .authType(r.authType())
                .tokenEndpoint(r.tokenEndpoint())
                .clientId(r.clientId())
                .keyId(r.keyId())
                .jwksUrl(r.jwksUrl())
                .tenant(r.tenant())
                .mtlsCredentialRef(r.mtlsCredentialRef())
                .scopes(r.scopes())
                .credentialRef(r.credentialRef())
                .igVersion(r.igVersion())
                .status(r.status())
                .lastVerifiedAt(r.lastVerifiedAt())
                .contactInfo(r.contactInfo())
                .createdAt(r.createdAt())
                .updatedAt(r.updatedAt());
    }
}
