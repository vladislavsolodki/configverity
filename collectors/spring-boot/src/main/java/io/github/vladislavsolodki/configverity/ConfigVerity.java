package io.github.vladislavsolodki.configverity;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonPrimitive;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.bind.AbstractBindHandler;
import org.springframework.boot.context.properties.bind.BindContext;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.ConfigurationProperty;
import org.springframework.boot.context.properties.source.ConfigurationPropertyName;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.boot.origin.Origin;
import org.springframework.boot.origin.PropertySourceOrigin;
import org.springframework.boot.origin.TextResourceOrigin;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.PropertySource;
import org.springframework.util.unit.DataSize;

/**
 * Captures explicitly selected effective configuration from a running Spring Boot context.
 * Environment and Binder observations read Spring's property resolution. Application-object observations
 * come from caller-supplied callbacks and do not trigger lookup or construction of arbitrary beans.
 */
public final class ConfigVerity {
    /** Observation kind routed through Spring's Environment lookup. */
    private static final String ENVIRONMENT = "environment";
    /** Observation kind routed through Spring's typed Binder. */
    private static final String BINDER = "binder";
    /** Disclosure policy that exposes existence without exporting the input. */
    private static final String PRESENCE = "presence";
    /** Disclosure policy requiring explicit value grants in both documents. */
    private static final String VALUE = "value";
    /** Disclosure policy or state that withholds the underlying value. */
    private static final String PROTECTED = "protected";
    /** Type of a bounded component identifier supplied by the application. */
    private static final String IDENTITY = "identity";
    /** Type of a boolean component activation supplied by the application. */
    private static final String ACTIVATION = "activation";
    /** Field containing selected bindings or the resulting observation records. */
    private static final String OBSERVATIONS = "observations";
    /** Field that scopes both authorization and snapshot to an application release. */
    private static final String RELEASE = "release";
    /** Field selecting the wire format independently of the collector version. */
    private static final String SCHEMA_VERSION = "schemaVersion";
    /** Field binding selection, authorization and evidence to the same application. */
    private static final String APPLICATION = "application";
    /** Field used for the authorized profile allowlist and disclosed profile names. */
    private static final String PROFILES = "profiles";
    /** Field identifying the application instance that yielded the snapshot. */
    private static final String INSTANCE = "instance";
    /** Prefix followed by the scalar element type in a typed list declaration. */
    private static final String LIST_PREFIX = "list:";
    /** State for an observation that could not be obtained under the authorized selection. */
    private static final String UNAVAILABLE = "unavailable";
    /** Field containing permitted source categories and optional locations. */
    private static final String PROVENANCE = "provenance";
    /** State marking an observation whose authorized representation is available. */
    private static final String PRESENT = "present";
    /** State marking confirmed absence at the selected binding. */
    private static final String MISSING = "missing";
    /** Bounded profile names that may appear in snapshot metadata. */
    private static final Pattern PROFILE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,95}$");
    /** Observation sources accepted by version 1 capture documents. */
    private static final Set<String> KINDS = Set.of(ENVIRONMENT, BINDER, "configurationObject",
            "componentSetting", "componentActivation", "componentIdentity");
    /** Export policies checked independently in the selection and authorization. */
    private static final Set<String> EXPORTS = Set.of(VALUE, PRESENCE, PROTECTED);
    /** Target Java classes for the supported scalar protocol types. */
    private static final Map<String, Class<?>> TYPES = Map.of("string", String.class, "boolean", Boolean.class,
            "integer", BigInteger.class, "decimal", BigDecimal.class, "duration", Duration.class,
            "dataSize", DataSize.class, ACTIVATION, Boolean.class, IDENTITY, String.class, PRESENCE, String.class);

    /** Capture has no instance state. */
    private ConfigVerity() {}

    /**
     * Writes one version 1 snapshot without replacing an existing destination. The plan selects observations
     * and the separate authorization limits the matching bindings, profile names, and value exports.
     * An observation that cannot be read safely is represented by its state. The snapshot identifies the
     * capture plan by digest. An external runner or verifier handles association with an execution attempt.
     *
     * <p>Pass non-null arguments and an initialized context. Suppliers run synchronously in the calling
     * thread. The caller owns the context and supplies any synchronization needed for live mutable state.
     * This method does not close the context or take a transactional view of the application.
     *
     * @param context running Spring context whose environment will be read
     * @param capturePlan path to the version 1 selection document
     * @param authorization path to the independently trusted capture authorization
     * @param output unused snapshot path in an existing trusted directory that supports hard links
     * @param observationSuppliers application-owned readers keyed by binding, or an empty map for Spring-only capture
     * @param clock time source for the snapshot timestamp
     * @throws IOException if a document cannot be read or validated, or the snapshot cannot be written
     */
    public static void capture(ConfigurableApplicationContext context, Path capturePlan, Path authorization,
            Path output, Map<String, Supplier<?>> observationSuppliers, Clock clock) throws IOException {
        var plan = StrictJson.read(capturePlan);
        var policy = StrictJson.read(authorization);
        StrictJson.fields(plan, SCHEMA_VERSION, "kind", APPLICATION, RELEASE, OBSERVATIONS);
        StrictJson.fields(policy, SCHEMA_VERSION, "kind", APPLICATION, RELEASE, ENVIRONMENT,
                INSTANCE, OBSERVATIONS, PROFILES);
        String application = identity(plan, APPLICATION);
        String release = identity(plan, RELEASE);
        if (!header(plan, "capturePlan") || !header(policy, "captureAuthorization")
                || !application.equals(identity(policy, APPLICATION)) || !release.equals(identity(policy, RELEASE))) {
            throw new IOException("capture plan and authorization identities are incompatible");
        }
        Map<String, Selection> selected = observations(plan);
        Map<String, Selection> permitted = observations(policy);
        Set<String> profiles = profiles(policy);
        var environment = context.getEnvironment();
        var snapshot = new JsonObject();
        snapshot.addProperty(SCHEMA_VERSION, 1);
        snapshot.addProperty("kind", "snapshot");
        snapshot.addProperty(APPLICATION, application);
        snapshot.addProperty(RELEASE, release);
        snapshot.addProperty(ENVIRONMENT, identity(policy, ENVIRONMENT));
        snapshot.addProperty(INSTANCE, identity(policy, INSTANCE));
        snapshot.addProperty("capturePlan", StrictJson.digest(plan));
        snapshot.addProperty("capturedAt", clock.instant().toString());
        var active = environment.getActiveProfiles();
        var defaults = environment.getDefaultProfiles();
        boolean profilesKnown = Arrays.stream(active).allMatch(profiles::contains)
                && Arrays.stream(defaults).allMatch(profiles::contains);
        snapshot.addProperty("profilesKnown", profilesKnown);
        if (profilesKnown) {
            snapshot.add("activeProfiles", strings(List.of(active)));
            snapshot.add("defaultProfiles", strings(List.of(defaults)));
        }
        var values = new JsonArray();
        for (String id : selected.keySet().stream().sorted().toList()) {
            Selection request = selected.get(id);
            Selection allowed = permitted.get(id);
            values.add(observe(id, request, allowed, environment, observationSuppliers));
        }
        snapshot.add(OBSERVATIONS, values);
        write(output, snapshot);
    }

    /**
     * Recognizes the expected version 1 document kind after field validation.
     * @param document parsed capture input
     * @param kind required document kind
     * @return whether the header selects the expected wire contract
     * @throws IOException if a header field has an invalid representation
     */
    private static boolean header(JsonObject document, String kind) throws IOException {
        JsonElement version = document.get(SCHEMA_VERSION);
        return version.isJsonPrimitive() && version.getAsJsonPrimitive().isNumber()
                && version.getAsNumber().longValue() == 1 && kind.equals(StrictJson.string(document, "kind"));
    }

    /**
     * Reads a bounded protocol identifier before carrying it into evidence metadata.
     * @param object parsed document containing the field
     * @param field exact JSON field name
     * @return validated identifier
     * @throws IOException if the value is absent or invalid
     */
    private static String identity(JsonObject object, String field) throws IOException {
        String value = StrictJson.string(object, field);
        if (!value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,95}")) {
            throw new IOException("invalid capture identity");
        }
        return value;
    }

    /**
     * Indexes explicit selections by logical ID and rejects invalid definitions or duplicates.
     * @param document parsed plan or authorization
     * @return selections keyed by logical observation ID
     * @throws IOException if the field is missing, malformed, contradictory or over its limit
     */
    private static Map<String, Selection> observations(JsonObject document) throws IOException {
        var element = document.get(OBSERVATIONS);
        if (!element.isJsonArray()) {
            throw new IOException("capture observations must be an array");
        }
        Map<String, Selection> definitions = new HashMap<>();
        for (var entry : element.getAsJsonArray()) {
            if (!entry.isJsonObject()) {
                throw new IOException("invalid capture observation");
            }
            var definition = entry.getAsJsonObject();
            StrictJson.fields(definition, "id", "kind", "type", "binding", "export");
            String id = identity(definition, "id");
            String kind = StrictJson.string(definition, "kind");
            String type = StrictJson.string(definition, "type");
            String binding = StrictJson.string(definition, "binding");
            String export = StrictJson.string(definition, "export");
            boolean supportedType = TYPES.containsKey(type)
                    || (type.startsWith(LIST_PREFIX) && TYPES.containsKey(type.substring(LIST_PREFIX.length()))
                    && !Set.of(PRESENCE, ACTIVATION, IDENTITY).contains(type.substring(LIST_PREFIX.length())));
            if (!KINDS.contains(kind) || !EXPORTS.contains(export) || !supportedType
                    || binding.isEmpty() || binding.length() > 512 || binding.codePoints().anyMatch(c -> c < 32 || c == 127)
                    || definitions.putIfAbsent(id, new Selection(kind, type, binding, export)) != null) {
                throw new IOException("invalid or duplicate capture observation");
            }
        }
        return definitions;
    }

    /**
     * Reads the allowlist that controls disclosure of active and default profile names.
     * @param policy validated authorization object containing the profile array
     * @return unique authorized profile names
     * @throws IOException if a profile is invalid or repeated, or the field is not an array
     */
    private static Set<String> profiles(JsonObject policy) throws IOException {
        if (!policy.get(PROFILES).isJsonArray()) {
            throw new IOException("authorized profiles must be an array");
        }
        Set<String> profiles = new HashSet<>();
        for (var element : policy.getAsJsonArray(PROFILES)) {
            if (!element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString()
                    || !PROFILE_NAME.matcher(element.getAsString()).matches()
                    || !profiles.add(element.getAsString())) {
                throw new IOException("invalid authorized profile");
            }
        }
        return profiles;
    }

    /**
     * Dispatches one authorized observation. A missing or mismatched approval becomes unavailable before
     * any reader is invoked. Value export requires both documents to allow it. Reader failures become invalid.
     * @param id logical observation identifier
     * @param requested plan selection
     * @param allowed matching authorization entry, or null if absent
     * @param environment initialized Spring environment
     * @param suppliers caller-owned application readers keyed by binding
     * @return observation with its state and permitted metadata
     */
    private static JsonObject observe(String id, Selection requested, Selection allowed, ConfigurableEnvironment environment,
            Map<String, Supplier<?>> suppliers) {
        var value = new JsonObject();
        value.addProperty("id", id);
        value.addProperty("kind", requested.kind());
        value.addProperty("type", requested.type());
        if (allowed == null || !allowed.matches(requested)) {
            return state(value, UNAVAILABLE);
        }
        boolean exportValue = VALUE.equals(requested.export()) && VALUE.equals(allowed.export());
        try {
            if (ENVIRONMENT.equals(requested.kind()) || BINDER.equals(requested.kind())) {
                return configuration(value, requested, environment, exportValue);
            }
            Supplier<?> supplier = suppliers.get(requested.binding());
            if (supplier == null) {
                return state(value, UNAVAILABLE);
            }
            Object supplied = supplier.get();
            value.addProperty("source", "programmatic");
            value.addProperty(PROVENANCE, "available");
            if (supplied == null) {
                return state(value, "null");
            }
            if (!exportValue) {
                return state(value, PROTECTED);
            }
            if (PRESENCE.equals(requested.type())) {
                value.addProperty(VALUE, PRESENT);
                return state(value, PRESENT);
            }
            value.add(VALUE, encode(requested.type(), supplied));
            return state(value, PRESENT);
        } catch (RuntimeException | IOException failure) {
            value.remove(VALUE);
            return state(value, "invalid");
        }
    }

    /**
     * Checks raw candidates for undisclosed inputs before converting a value through Spring.
     * @param output observation being assembled
     * @param selection authorized Spring binding
     * @param environment initialized Spring environment
     * @param exportValue whether the capture may disclose the selected representation
     * @return the observation with the permitted evidence
     * @throws IOException if the effective value cannot be encoded
     */
    private static JsonObject configuration(JsonObject output, Selection selection, ConfigurableEnvironment environment,
            boolean exportValue) throws IOException {
        var name = ConfigurationPropertyName.of(selection.binding());
        var candidates = propertyCandidates(environment, name);
        recordCandidates(output, candidates.categories());
        boolean environmentLookup = ENVIRONMENT.equals(selection.kind());
        Object raw = environmentLookup ? firstEnvironmentProperty(environment, selection.binding()) : candidates.firstValue();
        if (!exportValue || PRESENCE.equals(selection.type())) {
            return recordPresence(output, raw != null || environment.containsProperty(selection.binding()), exportValue);
        }
        boolean list = selection.type().startsWith(LIST_PREFIX);
        if (raw == null && (environmentLookup || !list)) {
            return state(output, environment.containsProperty(selection.binding()) ? UNAVAILABLE : MISSING);
        }
        if (raw != null && !safeRaw(raw)) {
            return state(output, PROTECTED);
        }
        if (environmentLookup) {
            return observeEnvironment(output, selection, environment, list);
        }
        return observeBinder(output, selection, environment, name, candidates, list);
    }

    /**
     * Distinguishes absence, protected presence, and an authorized presence marker.
     * @param output observation being assembled
     * @param present whether the binding was observed
     * @param exportValue whether the presence marker may be exported
     * @return the updated observation
     */
    private static JsonObject recordPresence(JsonObject output, boolean present, boolean exportValue) {
        if (!present) {
            return state(output, MISSING);
        }
        if (!exportValue) {
            return state(output, PROTECTED);
        }
        output.addProperty(VALUE, PRESENT);
        return state(output, PRESENT);
    }

    /**
     * Records candidate source categories in precedence order while retaining only the first raw property.
     * @param environment initialized Spring environment
     * @param name canonical name used by Spring's configuration property sources
     * @return first property and candidate categories for this observation
     */
    private static PropertyCandidates propertyCandidates(ConfigurableEnvironment environment, ConfigurationPropertyName name) {
        List<String> categories = new ArrayList<>();
        ConfigurationProperty first = null;
        for (var source : ConfigurationPropertySources.get(environment)) {
            var property = source.getConfigurationProperty(name);
            if (property == null) {
                continue;
            }
            if (first == null) {
                first = property;
            }
            categories.add(category(source.getUnderlyingSource()));
        }
        return new PropertyCandidates(first, categories);
    }

    /**
     * Finds the first raw Environment property without resolving placeholders.
     * @param environment initialized Spring environment
     * @param binding exact property name
     * @return first raw value or null if none is present
     */
    private static Object firstEnvironmentProperty(ConfigurableEnvironment environment, String binding) {
        for (var source : environment.getPropertySources()) {
            Object value = source.getProperty(binding);
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    /**
     * Publishes candidate categories as partial provenance without inferring the effective source.
     * @param output observation being assembled
     * @param categories safe source categories in lookup order
     */
    private static void recordCandidates(JsonObject output, List<String> categories) {
        if (categories.isEmpty()) {
            output.addProperty(PROVENANCE, UNAVAILABLE);
            return;
        }
        output.add("candidates", strings(categories));
        output.addProperty(PROVENANCE, "partial");
    }

    /**
     * Converts an approved scalar through the Environment. List retrieval is unavailable on this path.
     * @param output observation being assembled
     * @param selection authorized Environment binding and type
     * @param environment initialized Spring environment
     * @param list whether the selection requires a list
     * @return the observation with its effective value or unavailable state
     * @throws IOException if conversion leaves a value that the protocol cannot encode
     */
    private static JsonObject observeEnvironment(JsonObject output, Selection selection, ConfigurableEnvironment environment,
            boolean list) throws IOException {
        if (list) {
            return state(output, UNAVAILABLE);
        }
        Object effective = environment.getProperty(selection.binding(), TYPES.get(selection.type()));
        return recordEffective(output, selection.type(), effective);
    }

    /**
     * Binds a typed scalar or list and requires safe raw evidence before disclosure.
     * @param output observation being assembled
     * @param selection authorized Binder binding and type
     * @param environment initialized Spring environment
     * @param name canonical Spring property name
     * @param candidates pre-binding source lookup
     * @param list whether the selected type is a list
     * @return observation carrying effective evidence or its unavailable or protected state
     * @throws IOException if a value cannot be encoded in the protocol
     */
    private static JsonObject observeBinder(JsonObject output, Selection selection, ConfigurableEnvironment environment,
            ConfigurationPropertyName name, PropertyCandidates candidates, boolean list) throws IOException {
        var binder = Binder.get(environment);
        var evidence = new RawBinding();
        Bindable<?> target = list ? Bindable.listOf(TYPES.get(selection.type().substring(LIST_PREFIX.length())))
                : Bindable.of(TYPES.get(selection.type()));
        Object effective = binder.bind(name, target, evidence).orElse(null);
        if (evidence.protectedValue || effective != null && !evidence.observed) {
            return state(output, PROTECTED);
        }
        if (!list && candidates.first() != null && candidates.first().equals(evidence.bound)) {
            recordOrigin(output, candidates.categories().getFirst(), evidence.location);
        }
        return recordEffective(output, selection.type(), effective);
    }

    /**
     * Records an established source and, for recognized file categories, one-based coordinates without paths.
     * @param output observation whose provenance is being assembled
     * @param source safe source category
     * @param origin text location, or null when unavailable
     */
    private static void recordOrigin(JsonObject output, String source, TextResourceOrigin.Location origin) {
        output.addProperty("source", source);
        output.addProperty(PROVENANCE, "available");
        if (Set.of("packaged", "externalFile").contains(source) && origin != null) {
            var location = new JsonObject();
            location.addProperty("line", origin.getLine() + 1);
            location.addProperty("column", origin.getColumn() + 1);
            output.add("location", location);
        }
    }

    /**
     * Encodes an effective value or reports it as missing when Spring returns null.
     * @param output observation being assembled
     * @param type selected protocol representation
     * @param effective resolved value or null for absence
     * @return the updated observation
     * @throws IOException if the resolved value violates the representation
     */
    private static JsonObject recordEffective(JsonObject output, String type, Object effective) throws IOException {
        if (effective == null) {
            return state(output, MISSING);
        }
        output.add(VALUE, encode(type, effective));
        return state(output, PRESENT);
    }

    /**
     * Raw candidates for a single binding, confined to one observation.
     * @param first highest-precedence property, or null when no property matched
     * @param categories source categories in precedence order
     */
    private record PropertyCandidates(ConfigurationProperty first, List<String> categories) {
        /** @return the first raw value, or null if no candidate was found */
        Object firstValue() {
            return first == null ? null : first.getValue();
        }
    }

    /**
     * Checks bounded raw scalar inputs and flat lists before resolution can disclose a placeholder.
     * @param input unresolved Spring property, which may be null
     * @return whether the input can be inspected without following a placeholder
     */
    private static boolean safeRaw(Object input) {
        if (input instanceof String string) {
            return !string.contains("${");
        }
        if (input instanceof List<?> list) {
            return list.size() <= 4096 && list.stream().allMatch(ConfigVerity::safeScalar);
        }
        return input instanceof Number || input instanceof Boolean;
    }

    /**
     * Applies the raw value policy to a list element without permitting nested lists.
     * @param input raw list element
     * @return whether the raw scalar passes the disclosure check
     */
    private static boolean safeScalar(Object input) {
        return !(input instanceof List<?>) && safeRaw(input);
    }

    /** Collects raw provenance for a single synchronous Binder invocation. */
    private static final class RawBinding extends AbstractBindHandler {
        /** Whether a successful callback exposed a raw property. */
        private boolean observed;
        /** Sticky disclosure decision across scalar and list-element callbacks. */
        private boolean protectedValue;
        /** Most recent raw property reported by the Binder. */
        private ConfigurationProperty bound;
        /** Most recent recognized text location, without a resource name. */
        private TextResourceOrigin.Location location;

        /**
         * Records raw evidence without changing the value returned by Spring.
         * @param name property being bound
         * @param target requested binding type
         * @param context Binder context holding the current source property
         * @param result effective value produced by Spring
         * @return the supplied result
         */
        @Override
        public Object onSuccess(ConfigurationPropertyName name, Bindable<?> target, BindContext context, Object result) {
            var property = context.getConfigurationProperty();
            if (property != null) {
                bound = property;
                observed = true;
                protectedValue = protectedValue || !safeRaw(property.getValue());
                var text = textLocation(property.getOrigin());
                if (text != null) {
                    location = text;
                }
            }
            return result;
        }

        /**
         * Extracts a location from a supported Spring origin.
         * @param candidate observed origin, which may be null
         * @return text location or null when unavailable
         */
        private static TextResourceOrigin.Location textLocation(Origin candidate) {
            Origin origin = candidate instanceof PropertySourceOrigin source ? source.getOrigin() : candidate;
            if (!(origin instanceof TextResourceOrigin text)) {
                return null;
            }
            var location = text.getLocation();
            if (location == null || location.getLine() < 0 || location.getColumn() < 0
                    || location.getLine() == Integer.MAX_VALUE || location.getColumn() == Integer.MAX_VALUE) {
                return null;
            }
            return location;
        }
    }

    /**
     * Maps recognized Spring property sources to stable categories without disclosing raw source names.
     * @param source underlying source object exposed by Spring
     * @return safe category for the supplied source
     */
    private static String category(Object source) {
        if (source instanceof PropertySource<?> properties) {
            String name = properties.getName();
            if ("commandLineArgs".equals(name)) {
                return "commandLine";
            }
            if ("systemEnvironment".equals(name)) {
                return ENVIRONMENT;
            }
            if ("systemProperties".equals(name)) {
                return "systemProperties";
            }
            if (name.startsWith("Config resource 'class path resource")) {
                return "packaged";
            }
            if (name.startsWith("Config resource 'file")) {
                return "externalFile";
            }
        }
        return "other";
    }

    /**
     * Sets the protocol state on the observation under construction.
     * @param observation object to update
     * @param state evidence state supported by the protocol
     * @return the same observation for immediate publication by the caller
     */
    private static JsonObject state(JsonObject observation, String state) {
        observation.addProperty("state", state);
        return observation;
    }

    /**
     * Preserves the order of profile names or source categories in a JSON array.
     * @param strings values in their intended publication order
     * @return independent JSON array
     */
    private static JsonArray strings(List<String> strings) {
        var result = new JsonArray();
        strings.forEach(result::add);
        return result;
    }

    /**
     * Encodes an approved value using the protocol's exact numeric strings, base units, and list bounds.
     * @param type selected wire type
     * @param value non-null authorized value
     * @return encoded scalar or list
     * @throws IOException if the value is incompatible with the selected type or exceeds its limits
     */
    private static JsonElement encode(String type, Object value) throws IOException {
        if (type.startsWith(LIST_PREFIX) && value instanceof List<?> list && list.size() <= 4096) {
            var result = new JsonArray();
            for (Object element : list) {
                result.add(encode(type.substring(LIST_PREFIX.length()), element));
            }
            return result;
        }
        return switch (type) {
            case "string" -> new JsonPrimitive(StrictJson.text((String) value));
            case IDENTITY -> identityValue((String) value);
            case "boolean", ACTIVATION -> new JsonPrimitive((Boolean) value);
            case "integer" -> integerValue(value);
            case "decimal" -> new JsonPrimitive(((BigDecimal) value).toPlainString());
            case "duration" -> new JsonPrimitive(((Duration) value).toNanos() + "ns");
            case "dataSize" -> new JsonPrimitive(((DataSize) value).toBytes() + "B");
            default -> throw new IOException("unsupported exported value");
        };
    }

    /**
     * Validates an application-supplied component identity before export.
     * @param value supplied identifier
     * @return JSON string with the validated identity
     * @throws IOException if the identifier is outside protocol syntax
     */
    private static JsonPrimitive identityValue(String value) throws IOException {
        if (!value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,95}")) {
            throw new IOException("invalid component identity");
        }
        return new JsonPrimitive(value);
    }

    /**
     * Exports bounded exact integers as decimal strings without a floating-point conversion.
     * @param value integer value supplied by Spring or the application
     * @return decimal JSON string
     * @throws IOException if the type is unsupported or the resulting string is too long
     */
    private static JsonPrimitive integerValue(Object value) throws IOException {
        if (value instanceof BigInteger || value instanceof Long || value instanceof Integer
                || value instanceof Short || value instanceof Byte) {
            String text = value.toString();
            if (text.length() <= 129) {
                return new JsonPrimitive(text);
            }
        }
        throw new IOException("invalid exact integer observation");
    }

    /**
     * Stages a complete bounded UTF-8 snapshot next to its destination, then publishes it with an exclusive
     * hard link. The staged name is removed on success or failure. The parent must be trusted by the caller.
     * @param destination unused snapshot path in an existing trusted directory
     * @param snapshot complete snapshot to serialize
     * @throws IOException if staging, publication or cleanup fails
     */
    private static void write(Path destination, JsonObject snapshot) throws IOException {
        Path absolute = destination.toAbsolutePath();
        Path directory = absolute.getParent();
        byte[] data = snapshot.toString().getBytes(StandardCharsets.UTF_8);
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) || data.length > 1 << 20) {
            throw new IOException("snapshot destination or size is invalid");
        }
        Path staged = Files.createTempFile(directory, ".configverity-", ".json");
        try {
            Files.write(staged, data);
            Files.createLink(absolute, staged);
        } finally {
            Files.deleteIfExists(staged);
        }
    }

    /**
     * Selection or authorization for one logical observation.
     * @param kind observation source
     * @param type protocol representation
     * @param binding exact Spring property name or supplier key
     * @param export disclosure policy for that document
     */
    private record Selection(String kind, String type, String binding, String export) {
        /**
         * Compares the binding identity before the caller intersects disclosure policies.
         * @param other authorization or selection to compare
         * @return whether the kind, type and binding match
         */
        boolean matches(Selection other) {
            return kind.equals(other.kind) && type.equals(other.type) && binding.equals(other.binding);
        }
    }
}
